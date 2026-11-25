package pacer

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

type ClassBudget struct {
	Group string
	Spec  Spec
}

type Topology struct {
	Root    Spec
	Groups  map[string]Spec
	Classes map[string]ClassBudget
}

var (
	ErrPaused      = errors.New("pacer is paused")
	ErrReservation = errors.New("invalid rate reservation")
	ErrOutstanding = errors.New("pacer has an outstanding reservation")
	ErrBucket      = errors.New("unknown rate bucket")
	ErrUnsendable  = errors.New("datagram exceeds a bucket's maximum allowance")
)

type classBucket struct {
	group  string
	bucket *bucket
}

type TokenLedger struct {
	root    *bucket
	groups  map[string]*bucket
	classes map[string]classBucket
	paused  bool
	ticket  *Reservation
}

type Reservation struct {
	size  int
	route [3]*bucket
}

func New(topology Topology, now time.Time) (*TokenLedger, error) {
	return reconfigure(nil, topology, now)
}

func (l *TokenLedger) Reconfigured(topology Topology, now time.Time) (*TokenLedger, error) {
	if l.ticket != nil {
		return nil, ErrOutstanding
	}
	return reconfigure(l, topology, now)
}

func reconfigure(old *TokenLedger, topology Topology, now time.Time) (*TokenLedger, error) {
	if err := topology.Root.Validate(); err != nil {
		return nil, fmt.Errorf("root: %w", err)
	}
	next := &TokenLedger{
		groups:  make(map[string]*bucket, len(topology.Groups)),
		classes: make(map[string]classBucket, len(topology.Classes)),
	}
	if old != nil {
		next.paused = old.paused
	}
	choose := func(spec Spec, previous *bucket) *bucket {
		value := newBucket(spec, now, old == nil)
		if previous != nil {
			value = previous.reconfigure(spec, now, next.paused)
		}
		return &value
	}
	if old == nil {
		next.root = choose(topology.Root, nil)
	} else {
		next.root = choose(topology.Root, old.root)
	}
	for name, spec := range topology.Groups {
		if err := spec.Validate(); err != nil {
			return nil, fmt.Errorf("group %q: %w", name, err)
		}
		var previous *bucket
		if old != nil {
			previous = old.groups[name]
		}
		next.groups[name] = choose(spec, previous)
	}
	for name, class := range topology.Classes {
		if err := class.Spec.Validate(); err != nil {
			return nil, fmt.Errorf("class %q: %w", name, err)
		}
		if next.groups[class.Group] == nil {
			return nil, fmt.Errorf("class %q has unknown rate group %q", name, class.Group)
		}
		var previous *bucket
		if old != nil {
			previous = old.classes[name].bucket
		}
		next.classes[name] = classBucket{group: class.Group, bucket: choose(class.Spec, previous)}
	}
	return next, nil
}

func (l *TokenLedger) route(group, class string) ([3]*bucket, error) {
	child, found := l.classes[class]
	if !found || child.group != group {
		return [3]*bucket{}, ErrBucket
	}
	return [3]*bucket{l.root, l.groups[group], child.bucket}, nil
}

type Eligibility struct {
	Root  time.Time
	Group time.Time
	Class time.Time
}

func (e Eligibility) At() time.Time {
	return maxTime(e.Root, maxTime(e.Group, e.Class))
}

func (l *TokenLedger) readiness(route [3]*bucket, size int, now time.Time) (Eligibility, error) {
	if l.paused {
		return Eligibility{}, ErrPaused
	}
	var ready [3]time.Time
	for index, bucket := range route {
		if size <= 0 || int64(size) > bucket.spec.BurstBytes+bucket.spec.DebtBytes {
			return Eligibility{}, ErrUnsendable
		}
		bucket.refill(now)
		ready[index] = bucket.readiness(now, size)
	}
	return Eligibility{Root: ready[0], Group: ready[1], Class: ready[2]}, nil
}

func (l *TokenLedger) Check(group, class string, size int, now time.Time) (Eligibility, error) {
	route, err := l.route(group, class)
	if err != nil {
		return Eligibility{}, err
	}
	return l.readiness(route, size, now)
}

func (l *TokenLedger) Reserve(group, class string, size int, now time.Time) (*Reservation, time.Time, error) {
	if l.ticket != nil {
		return nil, time.Time{}, ErrOutstanding
	}
	route, err := l.route(group, class)
	if err != nil {
		return nil, time.Time{}, err
	}
	eligibility, err := l.readiness(route, size, now)
	if err != nil || eligibility.At().After(now) {
		return nil, eligibility.At(), err
	}
	reservation := &Reservation{size: size, route: route}
	for _, bucket := range route {
		bucket.free -= int64(size) * Scale
	}
	l.ticket = reservation
	return reservation, now, nil
}

func (l *TokenLedger) Settle(ticket *Reservation, accepted bool) error {
	if ticket == nil || l.ticket != ticket {
		return ErrReservation
	}
	if !accepted {
		for _, bucket := range ticket.route {
			bucket.free = min(bucket.spec.BurstBytes*Scale, bucket.free+int64(ticket.size)*Scale)
		}
	}
	l.ticket = nil
	return nil
}

func (l *TokenLedger) Pause(now time.Time) error {
	if l.ticket != nil {
		return ErrOutstanding
	}
	if l.paused {
		return nil
	}
	l.each(func(bucket *bucket) { bucket.refill(now) })
	l.paused = true
	return nil
}

func (l *TokenLedger) Resume(now time.Time) error {
	if l.ticket != nil {
		return ErrOutstanding
	}
	if !l.paused {
		return nil
	}
	l.each(func(bucket *bucket) { bucket.last = maxTime(now, bucket.last) })
	l.paused = false
	return nil
}

func (l *TokenLedger) Paused() bool {
	return l.paused
}

func (l *TokenLedger) each(f func(*bucket)) {
	f(l.root)
	for _, bucket := range l.groups {
		f(bucket)
	}
	for _, class := range l.classes {
		f(class.bucket)
	}
}

type Balance struct {
	Scope     string `json:"scope"`
	Name      string `json:"name,omitempty"`
	Spec      Spec   `json:"spec"`
	NanoBytes int64  `json:"nano_bytes"`
}

func (l *TokenLedger) Snapshot(now time.Time) []Balance {
	snapshot := func(scope, name string, bucket bucket) Balance {
		if !l.paused {
			bucket.refill(now)
		}
		return Balance{Scope: scope, Name: name, Spec: bucket.spec, NanoBytes: bucket.free}
	}
	result := make([]Balance, 0, 1+len(l.groups)+len(l.classes))
	result = append(result, snapshot("root", "", *l.root))
	for name, bucket := range l.groups {
		result = append(result, snapshot("group", name, *bucket))
	}
	for name, class := range l.classes {
		result = append(result, snapshot("class", name, *class.bucket))
	}
	sort.Slice(result[1:], func(i, j int) bool {
		a, b := result[i+1], result[j+1]
		if a.Scope == b.Scope {
			return a.Name < b.Name
		}
		return a.Scope > b.Scope
	})
	return result
}
