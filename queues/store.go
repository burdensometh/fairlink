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

// ActivityChange records one queue transitioning between empty and non-empty.
type ActivityChange struct {
	Class  string
	Active bool
}

// Store is owned by the engine's serialization lock.
type Store struct {
	classes map[string]*classQueue
	// active lists the classes whose queue is currently non-empty. The slice
	// makes enumeration proportional to occupancy instead of configuration
	// size; activeIndex gives O(1) membership for the swap-remove. changes is
	// the log of transitions since the scheduler last consumed them, so a
	// reader can update its own index incrementally instead of rescanning.
	active      []string
	activeIndex map[string]int
	changes     []ActivityChange
	reset       bool
	global      Limits
	nextID      uint64
	packets     int
	bytes       int
}

func New(global Limits, policies map[string]Policy) (*Store, error) {
	store := &Store{
		classes:     make(map[string]*classQueue),
		activeIndex: make(map[string]int),
		active:      make([]string, 0, len(policies)),
		changes:     make([]ActivityChange, 0, len(policies)),
	}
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
	if queue.ring.count == 1 {
		s.markActive(match.Class.Name)
	}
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
	if queue.ring.count == 0 {
		s.markIdle(slot.Match.Class.Name)
	}
	return slot
}

func (s *Store) markActive(name string) {
	if _, found := s.activeIndex[name]; found {
		return
	}
	s.activeIndex[name] = len(s.active)
	s.active = append(s.active, name)
	s.record(name, true)
}

func (s *Store) markIdle(name string) {
	i, found := s.activeIndex[name]
	if !found {
		return
	}
	last := len(s.active) - 1
	s.active[i] = s.active[last]
	s.activeIndex[s.active[i]] = i
	s.active = s.active[:last]
	delete(s.activeIndex, name)
	s.record(name, false)
}

// record appends a transition unless the log has grown past what an
// incremental reader should replay; then it falls back to a full reset so the
// next reader rebuilds from the active set.
func (s *Store) record(name string, active bool) {
	if s.reset {
		return
	}
	s.changes = append(s.changes, ActivityChange{Class: name, Active: active})
	if len(s.changes) > 4*len(s.classes)+64 {
		s.changes = s.changes[:0]
		s.reset = true
	}
}

func (s *Store) Pending(name string) bool {
	queue := s.classes[name]
	return queue != nil && queue.ring.count != 0
}

func (s *Store) CanReconfigure(global Limits, policies map[string]Policy) error {
	if err := global.Validate(); err != nil {
		return err
	}
	if !global.holds(s.packets, s.bytes) {
		return fmt.Errorf("new global limits cannot hold existing backlog")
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
				return fmt.Errorf("cannot remove queue %q with backlog", name)
			}
			continue
		}
		if err := policy.Validate(); err != nil {
			return fmt.Errorf("queue %q: %w", name, err)
		}
		if queue != nil && !policy.Limits.holds(queue.ring.count, queue.bytes) {
			return fmt.Errorf("new limits for queue %q cannot hold existing backlog", name)
		}
	}
	return nil
}

func (s *Store) Reconfigure(global Limits, policies map[string]Policy) error {
	if err := s.CanReconfigure(global, policies); err != nil {
		return err
	}
	for name := range s.classes {
		if _, found := policies[name]; !found {
			delete(s.classes, name)
			s.markIdle(name)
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

// Activity returns the transitions recorded since the previous call, and
// resets the log. When reset is true the caller must rebuild its state from
// ActiveInto instead of applying the (possibly empty) delta. The returned
// slice is owned by the store and is only valid until the next transition.
func (s *Store) Activity() (changes []ActivityChange, reset bool) {
	changes, reset = s.changes, s.reset
	s.changes = s.changes[:0]
	s.reset = false
	return changes, reset
}

// ActiveInto appends the names of every non-empty queue to dst and returns the
// extended slice. Callers reuse the backing array to avoid per-round
// allocation; the order is unspecified and may change between calls.
func (s *Store) ActiveInto(dst []string) []string {
	return append(dst, s.active...)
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
