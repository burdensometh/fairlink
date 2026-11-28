package scheduler

import (
	"fmt"
	"sort"

	"fairlink/classify"
)

type lane struct {
	names  []string
	cursor int
	groups map[string]string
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
			if previous != nil && previous.spec.FlowClass.SameIdentity(class.FlowClass) {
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
	if old != nil {
		s.regular.chooseStart(old.regular)
		s.control.chooseStart(old.control)
		s.controlBytes = min(old.controlBytes, options.ControlBurstBytes)
		s.rounds = old.rounds
	}
	return s, nil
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
