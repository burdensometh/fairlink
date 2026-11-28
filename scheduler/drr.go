package scheduler

import (
	"fmt"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

type QueueView interface {
	Peek(class string) (queues.QueueSlot, bool)
}

type RateView interface {
	Check(group, class string, size int, now time.Time) (pacer.Eligibility, error)
}

type Selection struct {
	Slot  queues.QueueSlot
	pick  *classState
	lane  *lane
	round uint64
}

type SchedulerRound struct {
	Number         uint64    `json:"number"`
	At             time.Time `json:"at"`
	WakeAt         time.Time `json:"wake_at,omitempty"`
	Visits         int       `json:"visits"`
	Empty          int       `json:"empty"`
	PacingBlocked  int       `json:"pacing_blocked"`
	RootHeld       int       `json:"root_held"`
	GroupDeferred  int       `json:"group_deferred"`
	RetryBlocked   int       `json:"retry_blocked"`
	DeficitBlocked int       `json:"deficit_blocked"`
	SelectedClass  string    `json:"selected_class,omitempty"`
	SelectedID     uint64    `json:"selected_id,omitempty"`
}

func (r *SchedulerRound) waitUntil(at time.Time) {
	if r.WakeAt.IsZero() || at.Before(r.WakeAt) {
		r.WakeAt = at
	}
}

type scanResult struct {
	selected      *Selection
	rootHeldBytes int
}

func (r scanResult) size() int {
	if r.selected != nil {
		return r.selected.Slot.Packet.Size()
	}
	return r.rootHeldBytes
}

func (s *Scheduler) Choose(queue QueueView, rate RateView, now time.Time) (*Selection, SchedulerRound, error) {
	s.rounds++
	round := SchedulerRound{Number: s.rounds, At: now}
	control, err := s.scan(&s.control, queue, rate, &round)
	if err != nil {
		return nil, round, err
	}
	if size := control.size(); size > 0 && s.controlBytes+size <= s.options.ControlBurstBytes {
		return selectPacket(control.selected, round)
	}
	regular, err := s.scan(&s.regular, queue, rate, &round)
	if err != nil {
		return nil, round, err
	}
	if regular.size() > 0 {
		return selectPacket(regular.selected, round)
	}
	return selectPacket(control.selected, round)
}

func selectPacket(selection *Selection, round SchedulerRound) (*Selection, SchedulerRound, error) {
	if selection != nil {
		round.SelectedID = selection.Slot.ID
		round.SelectedClass = selection.Slot.Match.Class.Name
	}
	return selection, round, nil
}

func (s *Scheduler) scan(lane *lane, queue QueueView, rate RateView, round *SchedulerRound) (scanResult, error) {
	if len(lane.names) == 0 {
		return scanResult{}, nil
	}
	// One pass can retire an existing turn, and each later pass can add
	// one quantum. The largest frame fits within this bound.
	for range 1 + (classify.MaxPacketBytes+MinQuantum-1)/MinQuantum {
		moreCredit := false
		for range lane.names {
			name := lane.names[lane.cursor]
			state := s.classes[name]
			round.Visits++
			group := state.spec.FlowClass.Group
			slot, exists := queue.Peek(name)
			if !exists {
				round.Empty++
				state.idle()
				s.clearGroupOwner(group, name)
				lane.advance()
				continue
			}
			if slot.RetryAt.After(round.At) {
				round.RetryBlocked++
				round.waitUntil(slot.RetryAt)
				s.clearGroupOwner(group, name)
				lane.advance()
				continue
			}
			if s.groupDeferred(queue, group, name, round.At) {
				round.GroupDeferred++
				lane.advance()
				continue
			}

			size := slot.Packet.Size()
			ready, err := rate.Check(group, name, size, round.At)
			if err != nil {
				return scanResult{}, fmt.Errorf("queue %s packet %d: %w", name, slot.ID, err)
			}
			if ready.Class.After(round.At) {
				s.clearGroupOwner(group, name)
				round.PacingBlocked++
				round.waitUntil(ready.At())
				lane.advance()
				continue
			}

			if !state.credited {
				state.deficit += state.spec.Quantum
				state.credited = true
			}
			if size > state.deficit {
				state.credited = false
				moreCredit = true
				round.DeficitBlocked++
				s.clearGroupOwner(group, name)
				lane.advance()
				continue
			}

			if ready.Group.After(round.At) {
				s.groups[group] = name
				round.PacingBlocked++
				round.waitUntil(ready.At())
				lane.advance()
				continue
			}
			if ready.Root.After(round.At) {
				// Once an entitled head can pass its own rate buckets, let
				// the shared root accumulate enough for that frame.
				round.PacingBlocked++
				round.RootHeld++
				round.waitUntil(ready.Root)
				return scanResult{rootHeldBytes: size}, nil
			}
			s.clearGroupOwner(group, name)
			return scanResult{selected: &Selection{Slot: slot, pick: state, lane: lane, round: round.Number}}, nil
		}
		if !moreCredit {
			break
		}
	}
	return scanResult{}, nil
}

// groupDeferred reports whether name must wait because another class —
// in either lane — already holds the shared group bucket while it
// accumulates enough for the owner's head. A hold is ignored once the
// owner's queue empties or its head is waiting for a retry, so unrelated
// traffic keeps its progress; the owner's own scan clears the hold when
// its class quota or deficit is not ready.
func (s *Scheduler) groupDeferred(queue QueueView, group, name string, now time.Time) bool {
	owner, held := s.groups[group]
	if !held || owner == name {
		return false
	}
	head, exists := queue.Peek(owner)
	if !exists || head.RetryAt.After(now) {
		delete(s.groups, group)
		return false
	}
	return true
}

func (s *Scheduler) clearGroupOwner(group, owner string) {
	if s.groups[group] == owner {
		delete(s.groups, group)
	}
}

func (s *Scheduler) Settle(selection *Selection, accepted, stillPending bool) error {
	if selection == nil || selection.round != s.rounds || selection.pick == nil {
		return fmt.Errorf("invalid scheduler selection")
	}
	state := selection.pick
	selection.pick = nil
	if accepted {
		size := selection.Slot.Packet.Size()
		state.deficit -= size
		if state.spec.FlowClass.Priority == classify.Control {
			s.controlBytes = min(s.options.ControlBurstBytes, s.controlBytes+size)
		} else {
			s.controlBytes = 0
		}
	}
	if !stillPending {
		state.idle()
	}
	if !accepted || !stillPending {
		selection.lane.advance()
	}
	return nil
}

var _ RateView = (*pacer.TokenLedger)(nil)
var _ QueueView = (*queues.Store)(nil)
