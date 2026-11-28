package scheduler

import (
	"fmt"
	"math/bits"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

// QueueView is the scheduler's read-only window on the queue store. Besides
// peeking a class, it reports which classes are non-empty so the scan can walk
// only active classes instead of every configured one.
type QueueView interface {
	Peek(class string) (queues.QueueSlot, bool)
	Activity() (changes []queues.ActivityChange, reset bool)
	ActiveInto(dst []string) []string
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
	// Sync the activity bitmap once: the queue cannot change during a scan, so
	// both lanes consult the same snapshot of non-empty classes.
	s.refresh(queue)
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

// scan walks a lane's classes in the configured cyclic order. Classes whose
// queue is empty are skipped without a probe: they carry no deficit and cannot
// own a group turn, so visiting them would only reset already-idle state. The
// round counters (Visits and Empty) are rebuilt from the activity bitmap so a
// scan reports exactly the same visitation it did when every class was probed.
// Selection order, the cursor left for the next round, and wake times are
// unchanged. Queue probes therefore scale with the number of non-empty
// classes rather than the number of configured ones.
func (s *Scheduler) scan(lane *lane, queue QueueView, rate RateView, round *SchedulerRound) (scanResult, error) {
	n := len(lane.names)
	if n == 0 {
		return scanResult{}, nil
	}
	start := lane.cursor
	// One pass can retire an existing turn, and each later pass can add
	// one quantum. The largest frame fits within this bound.
	for range 1 + (classify.MaxPacketBytes+MinQuantum-1)/MinQuantum {
		moreCredit := false
		var result scanResult
		var scanErr error
		stopped, stopIndex := lane.walk(start, func(index int) bool {
			name := lane.names[index]
			state := lane.states[index]
			group := state.spec.FlowClass.Group
			slot, exists := queue.Peek(name)
			if !exists {
				// The class became empty between refresh and this probe; the
				// store keeps the bitmap in step, so this is only possible if
				// a caller passed an inconsistent view. Treat it as empty.
				state.idle()
				lane.clearGroupOwner(group, name)
				return false
			}
			if slot.RetryAt.After(round.At) {
				round.RetryBlocked++
				round.waitUntil(slot.RetryAt)
				lane.clearGroupOwner(group, name)
				return false
			}
			if lane.groupDeferred(queue, group, name, round.At) {
				round.GroupDeferred++
				return false
			}

			size := slot.Packet.Size()
			ready, err := rate.Check(group, name, size, round.At)
			if err != nil {
				lane.cursor = index
				scanErr = fmt.Errorf("queue %s packet %d: %w", name, slot.ID, err)
				return true
			}
			if ready.Class.After(round.At) {
				lane.clearGroupOwner(group, name)
				round.PacingBlocked++
				round.waitUntil(ready.At())
				return false
			}

			if !state.credited {
				state.deficit += state.spec.Quantum
				state.credited = true
			}
			if size > state.deficit {
				state.credited = false
				moreCredit = true
				round.DeficitBlocked++
				lane.clearGroupOwner(group, name)
				return false
			}

			if ready.Group.After(round.At) {
				lane.groups[group] = name
				round.PacingBlocked++
				round.waitUntil(ready.At())
				return false
			}
			if ready.Root.After(round.At) {
				// Once an entitled head can pass its own rate buckets, let
				// the shared root accumulate enough for that frame.
				round.PacingBlocked++
				round.RootHeld++
				round.waitUntil(ready.Root)
				lane.cursor = index
				result = scanResult{rootHeldBytes: size}
				return true
			}
			lane.clearGroupOwner(group, name)
			lane.cursor = index
			result = scanResult{selected: &Selection{Slot: slot, pick: state, lane: lane, round: round.Number}}
			return true
		})
		// Account for the slot visits the full scan would have made: the
		// positional span traversed, with the inactive slots shown as empty.
		last := start
		if stopped {
			last = stopIndex
		} else {
			last = (start + n - 1) % n
		}
		round.Visits += lane.cyclicSpanInclusive(start, last)
		round.Empty += lane.inactiveInCyclic(start, last)
		// Release group turns owned by empty classes the walk would have
		// stepped on, so the next scan sees the same ownership the full scan
		// would have left behind.
		lane.clearReachedEmptyOwners(start, last)
		if stopped {
			if scanErr != nil {
				return scanResult{}, scanErr
			}
			return result, nil
		}
		lane.cursor = start
		if !moreCredit {
			break
		}
	}
	return scanResult{}, nil
}

// walk calls fn for each active class index in cyclic order starting at start,
// stopping early if fn returns true. It reports whether it stopped early and
// at which index.
func (l *lane) walk(start int, fn func(index int) bool) (bool, int) {
	if stop, index := l.scanRange(start, len(l.names), fn); stop {
		return true, index
	}
	return l.scanRange(0, start, fn)
}

// scanRange calls fn for each set bit index in [lo, hi), ascending, stopping
// if fn returns true. Word-level masking keeps the cost proportional to the
// active bits plus the bitmap size, not to hi-lo.
func (l *lane) scanRange(lo, hi int, fn func(index int) bool) (bool, int) {
	for lo < hi {
		word := &l.bits[lo>>6]
		end := min((lo>>6+1)*64, hi)
		mask := ^uint64(0) << uint(lo&63)
		if end&63 != 0 {
			mask &= (uint64(1) << uint(end&63)) - 1
		}
		pending := *word & mask
		for pending != 0 {
			tz := bits.TrailingZeros64(pending)
			if fn((lo>>6)*64 + tz) {
				return true, (lo>>6)*64 + tz
			}
			pending &= pending - 1
		}
		lo = end
	}
	return false, 0
}

func (l *lane) groupDeferred(queue QueueView, group, name string, now time.Time) bool {
	owner, held := l.groups[group]
	if !held || owner == name {
		return false
	}
	head, exists := queue.Peek(owner)
	if !exists || head.RetryAt.After(now) {
		delete(l.groups, group)
		return false
	}
	return true
}

func (l *lane) clearGroupOwner(group, owner string) {
	if l.groups[group] == owner {
		delete(l.groups, group)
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
