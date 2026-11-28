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
	// Held marks a packet admitted after an ordered class switch whose flow
	// still has older, differently classified packets outstanding.
	Held bool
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
	held   int
}

// flowOrder records every generation at which a reload moved this flow to a
// new class, together with the generations still queued. A packet admitted at
// Generation P is held while a switch G satisfies min(queued) < G <= P: the
// flow's stock from before that switch has not fully drained yet.
type flowOrder struct {
	segments map[uint64]int
	switches []uint64
}

func (f *flowOrder) add(generation uint64) {
	if f.segments == nil {
		f.segments = make(map[uint64]int)
	}
	f.segments[generation]++
}

func (f *flowOrder) remove(generation uint64) {
	if count := f.segments[generation]; count > 1 {
		f.segments[generation] = count - 1
		return
	}
	delete(f.segments, generation)
}

func (f *flowOrder) oldest() (uint64, bool) {
	var oldest uint64
	found := false
	for generation := range f.segments {
		if !found || generation < oldest {
			oldest, found = generation, true
		}
	}
	return oldest, found
}

// switchAt adds the generation of a reclassifying reload once.
func (f *flowOrder) switchAt(generation uint64) {
	index := sort.Search(len(f.switches), func(i int) bool { return f.switches[i] >= generation })
	if index < len(f.switches) && f.switches[index] == generation {
		return
	}
	f.switches = append(f.switches, 0)
	copy(f.switches[index+1:], f.switches[index:])
	f.switches[index] = generation
}

// held reports whether stock older than any pending switch stops a packet
// admitted at the given generation from dispatching.
func (f *flowOrder) held(generation uint64) bool {
	blocking, found := f.blocking()
	return found && blocking <= generation
}

// blocking returns the first switch that still separates the flow's oldest
// queued generation from newer stock.
func (f *flowOrder) blocking() (uint64, bool) {
	oldest, found := f.oldest()
	if !found {
		return 0, false
	}
	index := sort.Search(len(f.switches), func(i int) bool { return f.switches[i] > oldest })
	if index == len(f.switches) {
		return 0, false
	}
	return f.switches[index], true
}

func (f *flowOrder) prune() {
	oldest, found := f.oldest()
	if !found {
		return
	}
	keepFrom := sort.Search(len(f.switches), func(i int) bool { return f.switches[i] > oldest })
	f.switches = f.switches[keepFrom:]
}

// Handoff describes one flow whose post-switch packets are waiting for its
// earlier, differently classified packets to reach a terminal outcome.
type Handoff struct {
	Flow     string `json:"flow"`
	Switch   uint64 `json:"switch_generation"`
	Oldest   uint64 `json:"oldest_generation"`
	Previous string `json:"previous_class,omitempty"`
	Next     string `json:"next_class,omitempty"`
	Blocked  bool   `json:"blocked"`
}

func (s *Store) handoff(flow string, order *flowOrder) Handoff {
	oldest, _ := order.oldest()
	switchGeneration, blocked := order.blocking()
	return Handoff{Flow: flow, Switch: switchGeneration, Oldest: oldest, Blocked: blocked}
}

// Store is owned by the engine's serialization lock.
type Store struct {
	classes map[string]*classQueue
	global  Limits
	nextID  uint64
	packets int
	bytes   int
	ordered bool
	flows   map[string]*flowOrder
}

func New(global Limits, policies map[string]Policy) (*Store, error) {
	store := &Store{classes: make(map[string]*classQueue), flows: make(map[string]*flowOrder)}
	if err := store.Reconfigure(global, policies); err != nil {
		return nil, err
	}
	return store, nil
}

// SetOrdered selects whether a reclassified flow's newer packets wait for its
// older backlog. Disabling it immediately makes every queued packet eligible
// and forgets switch history.
func (s *Store) SetOrdered(ordered bool) {
	s.ordered = ordered
	if ordered {
		return
	}
	s.flows = make(map[string]*flowOrder)
	for _, queue := range s.classes {
		for offset := range queue.ring.count {
			slot := queue.ring.at(offset)
			if slot.Held {
				slot.Held = false
				queue.ring.setAt(offset, slot)
			}
		}
		queue.held = 0
	}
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
	if order := s.flows[p.Flow]; order != nil {
		slot.Held = order.held(match.Generation)
		order.add(match.Generation)
		if slot.Held {
			queue.held++
		}
	}
	queue.ring.push(slot)
	queue.bytes += size
	s.packets++
	s.bytes += size
	verdict.ID = slot.ID
	return verdict, nil
}

func (s *Store) order(flow string) *flowOrder {
	order := s.flows[flow]
	if order == nil {
		order = &flowOrder{}
		s.flows[flow] = order
	}
	return order
}

// held reports whether a newly admitted packet must wait behind an earlier
// class switch of the same flow.
func (s *Store) held(flow string, generation uint64) bool {
	order := s.flows[flow]
	return order != nil && order.held(generation)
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

// Peek returns the first dispatchable head, skipping packets held by an
// ordered handoff so that unrelated flows keep making progress.
func (s *Store) Peek(name string) (QueueSlot, bool) {
	queue := s.classes[name]
	if queue == nil || queue.held == queue.ring.count {
		return QueueSlot{}, false
	}
	for offset := range queue.ring.count {
		slot := queue.ring.at(offset)
		if !slot.Held {
			return slot, true
		}
	}
	return QueueSlot{}, false
}

func (s *Store) Finish(name string, id uint64) (QueueSlot, error) {
	slot, found := s.Peek(name)
	if !found || id != slot.ID {
		return QueueSlot{}, ErrLease
	}
	queue := s.classes[name]
	offset, found := queue.find(id)
	if !found {
		return QueueSlot{}, ErrLease
	}
	return s.removeAt(queue, offset), nil
}

func (s *Store) Retry(name string, id uint64, retryAt time.Time) (QueueSlot, error) {
	slot, found := s.Peek(name)
	if !found || id != slot.ID {
		return QueueSlot{}, ErrLease
	}
	queue := s.classes[name]
	offset, found := queue.find(id)
	if !found {
		return QueueSlot{}, ErrLease
	}
	slot.Attempts++
	slot.RetryAt = retryAt
	queue.ring.setAt(offset, slot)
	return slot, nil
}

func (q *classQueue) find(id uint64) (int, bool) {
	for offset := range q.ring.count {
		if q.ring.at(offset).ID == id {
			return offset, true
		}
	}
	return 0, false
}

func (s *Store) removeFront(queue *classQueue) QueueSlot {
	return s.removeAt(queue, 0)
}

func (s *Store) removeAt(queue *classQueue, offset int) QueueSlot {
	slot := queue.ring.removeAt(offset)
	size := slot.Packet.Size()
	queue.bytes -= size
	if slot.Held {
		queue.held--
	}
	s.packets--
	s.bytes -= size
	s.terminal(slot)
	return slot
}

// terminal accounts for a packet leaving the store for good. Removing the
// flow's oldest generation can release newer packets that were waiting on it.
func (s *Store) terminal(slot QueueSlot) {
	order := s.flows[slot.Packet.Flow]
	if order == nil {
		return
	}
	if _, found := order.segments[slot.Match.Generation]; !found {
		return
	}
	before, had := order.oldest()
	order.remove(slot.Match.Generation)
	after, still := order.oldest()
	if !still {
		delete(s.flows, slot.Packet.Flow)
		return
	}
	if len(order.switches) == 0 {
		// No ordered switch can hold this flow any more.
		delete(s.flows, slot.Packet.Flow)
		return
	}
	if had && before == after {
		return
	}
	order.prune()
	for _, queue := range s.classes {
		for offset := range queue.ring.count {
			held := queue.ring.at(offset)
			if held.Held && held.Packet.Flow == slot.Packet.Flow && !s.held(held.Packet.Flow, held.Match.Generation) {
				held.Held = false
				queue.held--
				queue.ring.setAt(offset, held)
			}
		}
	}
}

// EstablishOrder records a generation at which the classifier moved the
// flow's packets, so packets admitted from now on wait for older stock. It
// returns the flows whose backlog contains packets the new rules would route
// elsewhere.
func (s *Store) EstablishOrder(classOf func(classify.PacketEnvelope) string, generation uint64) []Handoff {
	if !s.ordered {
		return nil
	}
	reclassified := make(map[string]uint64)
	previous := make(map[string]string)
	nextByFlow := make(map[string]string)
	for _, queue := range s.classes {
		for offset := range queue.ring.count {
			slot := queue.ring.at(offset)
			class := classOf(slot.Packet)
			if class == slot.Match.Class.Name {
				continue
			}
			if oldest, seen := reclassified[slot.Packet.Flow]; !seen || slot.Match.Generation < oldest {
				reclassified[slot.Packet.Flow] = slot.Match.Generation
				previous[slot.Packet.Flow] = slot.Match.Class.Name
			}
			nextByFlow[slot.Packet.Flow] = class
		}
	}
	flows := make([]string, 0, len(reclassified))
	for flow := range reclassified {
		flows = append(flows, flow)
	}
	sort.Strings(flows)
	handoffs := make([]Handoff, 0, len(flows))
	for _, flow := range flows {
		order := s.order(flow)
		order.switchAt(generation)
		// Seed from the live queues so ordering also works when the option is
		// switched on by a reload rather than present from the start.
		order.segments = make(map[uint64]int)
		for _, queue := range s.classes {
			for offset := range queue.ring.count {
				slot := queue.ring.at(offset)
				if slot.Packet.Flow == flow {
					order.add(slot.Match.Generation)
				}
			}
		}
		handoff := s.handoff(flow, order)
		handoff.Previous, handoff.Next = previous[flow], nextByFlow[flow]
		handoffs = append(handoffs, handoff)
	}
	return handoffs
}

// Handoffs snapshots the flows that still have a pending ordered handoff.
func (s *Store) Handoffs() []Handoff {
	handoffs := make([]Handoff, 0, len(s.flows))
	for flow, order := range s.flows {
		if _, found := order.oldest(); !found || len(order.switches) == 0 {
			continue
		}
		if handoff := s.handoff(flow, order); handoff.Blocked {
			handoffs = append(handoffs, handoff)
		}
	}
	sort.Slice(handoffs, func(i, j int) bool { return handoffs[i].Flow < handoffs[j].Flow })
	return handoffs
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
	HeldPackets      int    `json:"held_packets,omitempty"`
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
		depth := ClassDepth{Class: name, Depth: Depth{Packets: queue.ring.count, Bytes: queue.bytes}, HeldPackets: queue.held}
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
