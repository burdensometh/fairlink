package queues

// ring grows with actual occupancy, independently of configured capacity.
type ring struct {
	slots []QueueSlot
	head  int
	count int
}

func (r *ring) at(offset int) QueueSlot {
	return r.slots[(r.head+offset)%len(r.slots)]
}

func (r *ring) front() (QueueSlot, bool) {
	if r.count == 0 {
		return QueueSlot{}, false
	}
	return r.at(0), true
}

func (r *ring) push(slot QueueSlot) {
	if r.count == len(r.slots) {
		next := make([]QueueSlot, max(4, 2*len(r.slots)))
		if r.count != 0 {
			first := copy(next, r.slots[r.head:])
			copy(next[first:], r.slots[:r.head])
		}
		r.slots = next
		r.head = 0
	}
	r.slots[(r.head+r.count)%len(r.slots)] = slot
	r.count++
}

func (r *ring) pop() QueueSlot {
	slot := r.slots[r.head]
	r.slots[r.head] = QueueSlot{}
	r.count--
	if r.count == 0 {
		r.head = 0
		if len(r.slots) > 1024 {
			r.slots = nil
		}
	} else {
		r.head = (r.head + 1) % len(r.slots)
	}
	return slot
}

// removeAt detaches one slot while preserving the order of the others. The
// per-class queue is bounded, so the linear shift is acceptable; removing the
// front is the common case and stays constant time.
func (r *ring) removeAt(offset int) QueueSlot {
	if offset == 0 {
		return r.pop()
	}
	slot := r.at(offset)
	for index := offset; index < r.count-1; index++ {
		r.setAt(index, r.at(index+1))
	}
	r.setAt(r.count-1, QueueSlot{})
	r.count--
	return slot
}

func (r *ring) setAt(offset int, slot QueueSlot) {
	r.slots[(r.head+offset)%len(r.slots)] = slot
}
