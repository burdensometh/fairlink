package queues

import "sort"

// ReclaimedSlot records one packet removed from another queue so a reserved
// class could reclaim its contracted minimum. Class and Reason make the
// sacrifice queue independently auditable: every entry names the queue that
// gave up backlog and why.
type ReclaimedSlot struct {
	Slot   QueueSlot `json:"slot"`
	Class  string    `json:"class"`
	Reason Reason    `json:"reason"`
}

// borrowedCount reports how many tail packets of this queue are explicitly
// borrowable: only occupancy above the class reservation can ever be
// reclaimed. A class without a reservation lends every queued packet.
func (q *classQueue) borrowedCount() int {
	if q.policy.Reserved == nil {
		return q.ring.count
	}
	return max(0, q.ring.count-q.policy.Reserved.Packets)
}

// borrowedDepth reports the packet count and byte sum of the borrowable tail.
// Borrowed bytes are the actual sizes of the tail packets, not a subtraction
// from the reservation, because packet sizes need not be uniform.
func (q *classQueue) borrowedDepth() Depth {
	count := q.borrowedCount()
	bytes := 0
	for offset := q.ring.count - count; offset < q.ring.count; offset++ {
		bytes += q.ring.at(offset).Packet.Size()
	}
	return Depth{Packets: count, Bytes: bytes}
}

// reclaimCandidates lists queues (other than dst) that currently hold
// borrowable tail packets, in the deterministic sacrifice order: class name
// ascending, so the same backlog always produces the same sacrifice queue.
func (s *Store) reclaimCandidates(dst *classQueue) []*classQueue {
	names := make([]string, 0, len(s.classes))
	for name, queue := range s.classes {
		if queue != dst && queue.borrowedCount() > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	queues := make([]*classQueue, 0, len(names))
	for _, name := range names {
		queues = append(queues, s.classes[name])
	}
	return queues
}

// popBack removes and returns the tail packet of a queue. The tail is the
// most recently admitted borrowable packet, so reclaiming it preserves FIFO
// order for the packets each queue keeps.
func (s *Store) popBack(queue *classQueue) QueueSlot {
	index := (queue.ring.head + queue.ring.count - 1) % len(queue.ring.slots)
	slot := queue.ring.slots[index]
	queue.ring.slots[index] = QueueSlot{}
	queue.ring.count--
	if queue.ring.count == 0 {
		queue.ring.head = 0
	}
	size := slot.Packet.Size()
	queue.bytes -= size
	s.packets--
	s.bytes -= size
	return slot
}

// withinReservation reports whether admitting size to dst stays inside the
// class's contracted minimum. Only such arrivals trigger reclamation.
func withinReservation(dst *classQueue, size int) bool {
	if dst.policy.Reserved == nil {
		return false
	}
	return dst.policy.Reserved.holds(dst.ring.count+1, dst.bytes+size)
}

// planReclaim simulates freeing borrowable tail packets from other queues
// until the global limits admit size to dst. It changes no state: on failure
// every original queue stays untouched, which keeps the whole reclaim
// transaction atomic.
//
// Victim selection is a round-robin sweep over the candidate queues in name
// order. Each sweep takes at most one tail packet per queue, spreading the
// sacrifice instead of draining a single queue first.
func (s *Store) planReclaim(dst *classQueue, size int) ([]ReclaimedSlot, bool) {
	needPackets := s.packets + 1
	needBytes := s.bytes + size
	if s.global.holds(needPackets, needBytes) {
		return nil, true
	}
	candidates := s.reclaimCandidates(dst)
	if len(candidates) == 0 {
		return nil, false
	}
	borrowed := make([]int, len(candidates))
	tailOffset := make([]int, len(candidates))
	for i, queue := range candidates {
		borrowed[i] = queue.borrowedCount()
		// Logical offset of the current tail; reclaim walks it toward the head.
		tailOffset[i] = queue.ring.count - 1
	}
	freedPackets, freedBytes := 0, 0
	plan := make([]ReclaimedSlot, 0)
	for {
		progressed := false
		for i, queue := range candidates {
			if borrowed[i] == 0 {
				continue
			}
			// Each sweep takes at most the current tail of each candidate, so
			// the sacrifice spreads round-robin and never enters the reserved
			// head region bounded by borrowed[i].
			slot := queue.ring.at(tailOffset[i])
			tailOffset[i]--
			borrowed[i]--
			progressed = true
			freedPackets++
			freedBytes += slot.Packet.Size()
			plan = append(plan, ReclaimedSlot{
				Slot: slot, Class: queue.name, Reason: ReclaimedBacklog,
			})
			if s.global.holds(needPackets-freedPackets, needBytes-freedBytes) {
				return plan, true
			}
		}
		if !progressed {
			return nil, false
		}
	}
}

// reclaim executes a planned sacrifice transaction, removing the planned tail
// packets in plan order from their owning queues.
func (s *Store) reclaim(plan []ReclaimedSlot) []ReclaimedSlot {
	removed := make([]ReclaimedSlot, 0, len(plan))
	for _, victim := range plan {
		queue := s.classes[victim.Class]
		slot := s.popBack(queue)
		if slot.ID != victim.Slot.ID {
			panic("reclaim plan drifted from queue state")
		}
		removed = append(removed, ReclaimedSlot{
			Slot: slot, Class: victim.Class, Reason: ReclaimedBacklog,
		})
	}
	return removed
}
