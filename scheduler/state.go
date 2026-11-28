package scheduler

import (
	"fmt"
	"math/bits"
	"sort"

	"fairlink/classify"
)

type lane struct {
	names  []string
	states []*classState
	index  map[string]int
	bits   []uint64 // one bit per name: set when that class queue is non-empty
	cursor int
	groups map[string]string
}

// bind links the sorted names to their class state and sizes the activity
// bitmap. The bitmap mirrors the queue store's active set after each refresh.
func (l *lane) bind(classes map[string]*classState) {
	n := len(l.names)
	l.states = make([]*classState, n)
	l.index = make(map[string]int, n)
	l.bits = make([]uint64, (n+63)/64)
	for i, name := range l.names {
		l.index[name] = i
		l.states[i] = classes[name]
	}
}

func (l *lane) clearBits() {
	clear(l.bits)
}

func (l *lane) mark(name string) {
	i, ok := l.index[name]
	if !ok {
		return
	}
	mask := uint64(1) << uint(i&63)
	if l.bits[i>>6]&mask != 0 {
		return
	}
	l.bits[i>>6] |= mask
}

func (l *lane) unmark(index int) {
	mask := uint64(1) << uint(index&63)
	if l.bits[index>>6]&mask == 0 {
		return
	}
	l.bits[index>>6] &^= mask
}

func (l *lane) markIdle(name string) {
	if i, ok := l.index[name]; ok {
		l.unmark(i)
	}
}

// activeIn counts set bits in the half-open index range [lo, hi). Word-level
// masks and popcount keep this independent of the range width.
func (l *lane) activeIn(lo, hi int) int {
	count := 0
	for lo < hi {
		end := min((lo>>6+1)*64, hi)
		mask := ^uint64(0) << uint(lo&63)
		if end&63 != 0 {
			mask &= (uint64(1) << uint(end&63)) - 1
		}
		count += bits.OnesCount64(l.bits[lo>>6] & mask)
		lo = end
	}
	return count
}

// inactiveInCyclic counts inactive classes visited in cyclic order from start
// through stop inclusive. These are the visits the full scan would have made
// to empty queues; they are folded into the round counters without a probe.
func (l *lane) inactiveInCyclic(start, stop int) int {
	n := len(l.names)
	if start <= stop {
		return (stop - start + 1) - l.activeIn(start, stop+1)
	}
	span := (n - start) + (stop + 1)
	return span - l.activeIn(start, n) - l.activeIn(0, stop+1)
}

// clearReachedEmptyOwners reproduces the full scan's side effect on group
// ownership: when its positional walk reaches an empty class that owns a group
// turn, it releases that turn. The active-class scan never steps on empty
// classes, so it releases exactly the owners whose index lies in the cyclic
// span [start, last] it claims to have traversed. Owners outside that span are
// left untouched, matching a walk that stopped before reaching them.
func (l *lane) clearReachedEmptyOwners(start, last int) {
	if len(l.groups) == 0 {
		return
	}
	for group, owner := range l.groups {
		i, ok := l.index[owner]
		if !ok {
			continue
		}
		if l.bitSet(i) || !inCyclicSpan(start, last, i, len(l.names)) {
			continue
		}
		delete(l.groups, group)
	}
}

func (l *lane) bitSet(index int) bool {
	return l.bits[index>>6]&(uint64(1)<<uint(index&63)) != 0
}

// inCyclicSpan reports whether index lies in the inclusive cyclic range from
// start to last over n slots.
func inCyclicSpan(start, last, index, n int) bool {
	if start <= last {
		return start <= index && index <= last
	}
	return index >= start || index <= last
}

// cyclicSpanInclusive is the number of class slots from start through stop in
// cyclic order, inclusive of both ends.
func (l *lane) cyclicSpanInclusive(start, stop int) int {
	if start <= stop {
		return stop - start + 1
	}
	return (len(l.names) - start) + (stop + 1)
}

func (l *lane) chooseStart(old lane) {
	if len(old.names) == 0 || len(l.names) == 0 {
		return
	}
	// On reload keep the next surviving class in the old visit order.
	for offset := range old.names {
		name := old.names[(old.cursor+offset)%len(old.names)]
		index := sort.SearchStrings(l.names, name)
		if index < len(l.names) && l.names[index] == name {
			l.cursor = index
			return
		}
	}
}

func (l *lane) advance() {
	l.cursor = (l.cursor + 1) % len(l.names)
}

type classState struct {
	spec     Class
	deficit  int
	credited bool
}

func (c *classState) idle() {
	c.deficit = 0
	c.credited = false
}

type Scheduler struct {
	classes      map[string]*classState
	regular      lane
	control      lane
	synced       bool     // whether the activity bitmaps track the queue store
	active       []string // scratch buffer reused by full rebuilds
	controlBytes int
	options      Options
	rounds       uint64
}

func New(classes []Class, options Options) (*Scheduler, error) {
	return configure(nil, classes, options)
}

func (s *Scheduler) Reconfigured(classes []Class, options Options) (*Scheduler, error) {
	return configure(s, classes, options)
}

func configure(old *Scheduler, classes []Class, options Options) (*Scheduler, error) {
	if err := options.Validate(); err != nil {
		return nil, err
	}
	s := &Scheduler{
		classes: make(map[string]*classState, len(classes)),
		options: options,
		regular: lane{groups: make(map[string]string)},
		control: lane{groups: make(map[string]string)},
	}
	for _, class := range classes {
		if err := class.FlowClass.Validate(); err != nil {
			return nil, err
		}
		name := class.FlowClass.Name
		if class.Quantum < MinQuantum || class.Quantum > MaxQuantum || s.classes[name] != nil {
			return nil, fmt.Errorf("invalid scheduler class %q or quantum %d", name, class.Quantum)
		}
		state := &classState{spec: class}
		if old != nil {
			previous := old.classes[name]
			if previous != nil && previous.spec.FlowClass == class.FlowClass {
				state.deficit = min(previous.deficit, class.Quantum+classify.MaxPacketBytes)
				state.credited = previous.credited
			}
		}
		s.classes[name] = state
		if class.FlowClass.Priority == classify.Control {
			s.control.names = append(s.control.names, name)
		} else {
			s.regular.names = append(s.regular.names, name)
		}
	}
	sort.Strings(s.regular.names)
	sort.Strings(s.control.names)
	s.regular.bind(s.classes)
	s.control.bind(s.classes)
	if old != nil {
		s.regular.chooseStart(old.regular)
		s.control.chooseStart(old.control)
		s.controlBytes = min(old.controlBytes, options.ControlBurstBytes)
		s.rounds = old.rounds
	}
	return s, nil
}

// refresh brings each lane's activity bitmap in step with the queue store.
// It applies only the transitions logged since the last Choose; a fresh
// scheduler, or a store that dropped its log, triggers a full rebuild.
func (s *Scheduler) refresh(queue QueueView) {
	changes, reset := queue.Activity()
	if reset || !s.synced {
		s.synced = true
		s.active = queue.ActiveInto(s.active[:0])
		s.regular.clearBits()
		s.control.clearBits()
		for _, name := range s.active {
			s.regular.mark(name)
			s.control.mark(name)
		}
		return
	}
	for _, change := range changes {
		if change.Active {
			s.regular.mark(change.Class)
			s.control.mark(change.Class)
		} else {
			s.regular.markIdle(change.Class)
			s.control.markIdle(change.Class)
		}
	}
}

type Fairness struct {
	Class    string            `json:"class"`
	Priority classify.Priority `json:"priority"`
	Quantum  int               `json:"quantum"`
	Deficit  int               `json:"deficit"`
	Credited bool              `json:"credited"`
}

type State struct {
	Rounds       uint64      `json:"rounds"`
	ControlBytes int         `json:"control_bytes"`
	NextRegular  string      `json:"next_regular,omitempty"`
	NextControl  string      `json:"next_control,omitempty"`
	Classes      []Fairness  `json:"classes"`
	HeldGroups   []HeldGroup `json:"held_groups"`
}

type HeldGroup struct {
	Group    string            `json:"group"`
	Class    string            `json:"class"`
	Priority classify.Priority `json:"priority"`
}

func (s *Scheduler) heldGroups() []HeldGroup {
	held := make([]HeldGroup, 0, len(s.regular.groups)+len(s.control.groups))
	for group, class := range s.regular.groups {
		held = append(held, HeldGroup{Group: group, Class: class, Priority: classify.Regular})
	}
	for group, class := range s.control.groups {
		held = append(held, HeldGroup{Group: group, Class: class, Priority: classify.Control})
	}
	sort.Slice(held, func(i, j int) bool {
		if held[i].Group == held[j].Group {
			return held[i].Priority < held[j].Priority
		}
		return held[i].Group < held[j].Group
	})
	return held
}

func (s *Scheduler) Snapshot() State {
	snapshot := State{Rounds: s.rounds, ControlBytes: s.controlBytes, HeldGroups: s.heldGroups()}
	if len(s.regular.names) > 0 {
		snapshot.NextRegular = s.regular.names[s.regular.cursor]
	}
	if len(s.control.names) > 0 {
		snapshot.NextControl = s.control.names[s.control.cursor]
	}
	snapshot.Classes = make([]Fairness, 0, len(s.classes))
	for name, class := range s.classes {
		snapshot.Classes = append(snapshot.Classes, Fairness{
			Class:    name,
			Priority: class.spec.FlowClass.Priority,
			Quantum:  class.spec.Quantum,
			Deficit:  class.deficit,
			Credited: class.credited,
		})
	}
	sort.Slice(snapshot.Classes, func(i, j int) bool {
		return snapshot.Classes[i].Class < snapshot.Classes[j].Class
	})
	return snapshot
}
