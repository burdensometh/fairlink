package queues

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"fairlink/classify"
)

var ErrLease = errors.New("queue lease is stale")

type QueueSlot struct {
	ID       uint64
	Packet   classify.PacketEnvelope
	Match    classify.Match
	QueuedAt time.Time
	Attempts int
	RetryAt  time.Time
}

type Verdict struct {
	Reason  Reason
	ID      uint64
	Evicted []QueueSlot
}

type classQueue struct {
	policy Policy
	ring   ring
	bytes  int
}

// Store is owned by the engine's serialization lock.
type Store struct {
	classes map[string]*classQueue
	global  Limits
	nextID  uint64
	packets int
	bytes   int
}

func New(global Limits, policies map[string]Policy) (*Store, error) {
	store := &Store{classes: make(map[string]*classQueue)}
	if err := store.Reconfigure(global, policies); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) Enqueue(p classify.PacketEnvelope, match classify.Match, now time.Time) (Verdict, error) {
	queue, found := s.classes[match.Class.Name]
	if !found {
		return Verdict{}, fmt.Errorf("unconfigured queue %q", match.Class.Name)
	}
	size := p.Size()
	if size > queue.policy.Limits.Bytes || size > s.global.Bytes {
		return Verdict{Reason: PacketTooLarge}, nil
	}
	if s.nextID == math.MaxUint64 {
		return Verdict{}, fmt.Errorf("queue id space exhausted")
	}
	classFits := queue.policy.Limits.holds(queue.ring.count+1, queue.bytes+size)
	globalFits := s.global.holds(s.packets+1, s.bytes+size)
	verdict := Verdict{Reason: Admitted}

	if !classFits || !globalFits {
		switch queue.policy.Overflow {
		case Backpressure:
			verdict.Reason = WouldBlockGlobal
			if !classFits {
				verdict.Reason = WouldBlockClass
			}
			return verdict, nil
		case DropTail:
			verdict.Reason = GlobalLimit
			if !classFits {
				verdict.Reason = ClassLimit
			}
			return verdict, nil
		case DropHead:
			count, possible := s.planEviction(queue, size)
			if !possible {
				return Verdict{Reason: GlobalLimit}, nil
			}
			verdict.Evicted = make([]QueueSlot, 0, count)
			for range count {
				verdict.Evicted = append(verdict.Evicted, s.removeFront(queue))
			}
		}
	}

	s.nextID++
	slot := QueueSlot{ID: s.nextID, Packet: p.Clone(), Match: match, QueuedAt: now}
	queue.ring.push(slot)
	queue.bytes += size
	s.packets++
	s.bytes += size
	verdict.ID = slot.ID
	return verdict, nil
}

func (s *Store) planEviction(queue *classQueue, size int) (int, bool) {
	freed := 0
	for count := 0; count <= queue.ring.count; count++ {
		classFits := queue.policy.Limits.holds(queue.ring.count-count+1, queue.bytes-freed+size)
		globalFits := s.global.holds(s.packets-count+1, s.bytes-freed+size)
		if classFits && globalFits {
			return count, true
		}
		if count == queue.ring.count {
			break
		}
		freed += queue.ring.at(count).Packet.Size()
	}
	return 0, false
}

func (s *Store) Peek(name string) (QueueSlot, bool) {
	queue := s.classes[name]
	if queue == nil {
		return QueueSlot{}, false
	}
	return queue.ring.front()
}

func (s *Store) Finish(name string, id uint64) (QueueSlot, error) {
	slot, found := s.Peek(name)
	if !found || id != slot.ID {
		return QueueSlot{}, ErrLease
	}
	return s.removeFront(s.classes[name]), nil
}

func (s *Store) Retry(name string, id uint64, retryAt time.Time) (QueueSlot, error) {
	slot, found := s.Peek(name)
	if !found || id != slot.ID {
		return QueueSlot{}, ErrLease
	}
	queue := s.classes[name]
	slot.Attempts++
	slot.RetryAt = retryAt
	queue.ring.slots[queue.ring.head] = slot
	return slot, nil
}

func (s *Store) removeFront(queue *classQueue) QueueSlot {
	slot := queue.ring.pop()
	size := slot.Packet.Size()
	queue.bytes -= size
	s.packets--
	s.bytes -= size
	return slot
}

func (s *Store) Pending(name string) bool {
	queue := s.classes[name]
	return queue != nil && queue.ring.count != 0
}

type ConflictKind string

const (
	// ConflictLimits marks packet or byte caps that cannot hold the backlog.
	ConflictLimits ConflictKind = "limits"
	// ConflictRemove marks the removal of a queue that still holds packets.
	ConflictRemove ConflictKind = "remove"
)

// Conflict is one way a queue reconfiguration disagrees with the queued
// backlog. An empty Queue names the global scope.
type Conflict struct {
	Kind   ConflictKind
	Queue  string
	Detail string
}

func (c Conflict) Error() string {
	return c.Detail
}

// ReconfigureConflicts validates the proposed limits and lists every
// disagreement with the currently queued backlog in a stable order. A
// non-nil error is a validation failure, not a backlog conflict; collection
// stops at the first one.
func (s *Store) ReconfigureConflicts(global Limits, policies map[string]Policy) ([]Conflict, error) {
	if err := global.Validate(); err != nil {
		return nil, err
	}
	var conflicts []Conflict
	if !global.holds(s.packets, s.bytes) {
		conflicts = append(conflicts, Conflict{Kind: ConflictLimits, Detail: "new global limits cannot hold existing backlog"})
	}
	names := make([]string, 0, len(s.classes)+len(policies))
	for name := range s.classes {
		if _, stays := policies[name]; !stays {
			names = append(names, name)
		}
	}
	for name := range policies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		policy, stays := policies[name]
		queue := s.classes[name]
		if !stays {
			if queue.ring.count != 0 {
				conflicts = append(conflicts, Conflict{
					Kind:   ConflictRemove,
					Queue:  name,
					Detail: fmt.Sprintf("cannot remove queue %q with backlog", name),
				})
			}
			continue
		}
		if err := policy.Validate(); err != nil {
			return conflicts, fmt.Errorf("queue %q: %w", name, err)
		}
		if queue != nil && !policy.Limits.holds(queue.ring.count, queue.bytes) {
			conflicts = append(conflicts, Conflict{
				Kind:   ConflictLimits,
				Queue:  name,
				Detail: fmt.Sprintf("new limits for queue %q cannot hold existing backlog", name),
			})
		}
	}
	return conflicts, nil
}

func (s *Store) CanReconfigure(global Limits, policies map[string]Policy) error {
	conflicts, err := s.ReconfigureConflicts(global, policies)
	if len(conflicts) != 0 {
		return conflicts[0]
	}
	return err
}

func (s *Store) Reconfigure(global Limits, policies map[string]Policy) error {
	if err := s.CanReconfigure(global, policies); err != nil {
		return err
	}
	for name := range s.classes {
		if _, found := policies[name]; !found {
			delete(s.classes, name)
		}
	}
	for name, policy := range policies {
		queue := s.classes[name]
		if queue == nil {
			queue = &classQueue{}
			s.classes[name] = queue
		}
		queue.policy = policy
	}
	s.global = global
	return nil
}

type Depth struct {
	Packets int `json:"packets"`
	Bytes   int `json:"bytes"`
}

type ClassDepth struct {
	Class string `json:"class"`
	Depth
	HeadID           uint64 `json:"head_id,omitempty"`
	OldestAgeNanos   int64  `json:"oldest_age_ns,omitempty"`
	HeadGeneration   uint64 `json:"head_generation,omitempty"`
	HeadAttempts     int    `json:"head_attempts,omitempty"`
	HeadRetryInNanos int64  `json:"head_retry_in_ns,omitempty"`
}

func (s *Store) Depth() Depth {
	return Depth{Packets: s.packets, Bytes: s.bytes}
}

func (s *Store) Snapshot(now time.Time) []ClassDepth {
	depths := make([]ClassDepth, 0, len(s.classes))
	for name, queue := range s.classes {
		depth := ClassDepth{Class: name, Depth: Depth{Packets: queue.ring.count, Bytes: queue.bytes}}
		if slot, found := queue.ring.front(); found {
			depth.HeadID = slot.ID
			depth.OldestAgeNanos = max(0, now.Sub(slot.QueuedAt).Nanoseconds())
			depth.HeadGeneration = slot.Match.Generation
			depth.HeadAttempts = slot.Attempts
			depth.HeadRetryInNanos = max(0, slot.RetryAt.Sub(now).Nanoseconds())
		}
		depths = append(depths, depth)
	}
	sort.Slice(depths, func(i, j int) bool { return depths[i].Class < depths[j].Class })
	return depths
}
