package control

import (
	"errors"
	"fmt"
	"math"

	"fairlink/classify"
)

var (
	ErrGeneration = errors.New("configuration generation has changed")
	ErrBacklog    = errors.New("configuration conflicts with queued data")
)

func (e *Engine) Reload(config Config, expected uint64) (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if expected != 0 && expected != e.generation {
		return e.generation, ErrGeneration
	}
	if e.generation == math.MaxUint64 {
		return e.generation, fmt.Errorf("generation space exhausted")
	}
	next, err := config.compile(e.generation + 1)
	if err != nil {
		return e.generation, err
	}
	for _, entry := range e.current.config.Classes {
		name := entry.Name
		if e.queues.Pending(name) && next.byName[name] != entry.FlowClass {
			return e.generation, fmt.Errorf("%w: class %q cannot change group or priority", ErrBacklog, name)
		}
	}
	if err := e.queues.CanReconfigure(config.GlobalQueue, next.policies); err != nil {
		return e.generation, fmt.Errorf("%w: %v", ErrBacklog, err)
	}
	now := e.clock.Now()
	budget, err := e.ledger.Reconfigured(next.topology, now)
	if err != nil {
		return e.generation, err
	}
	schedule, err := e.scheduler.Reconfigured(next.classes, config.Scheduler)
	if err != nil {
		return e.generation, err
	}
	if e.hooks.BeforeReload != nil {
		if err := e.hooks.BeforeReload(ReloadBoundary{Previous: e.generation, Next: e.generation + 1}); err != nil {
			return e.generation, fmt.Errorf("reload canceled at commit boundary: %w", err)
		}
	}

	if err := e.queues.Reconfigure(config.GlobalQueue, next.policies); err != nil {
		return e.generation, err
	}
	e.queues.SetOrdered(config.OrderedReclass)
	for name, traffic := range e.classMetrics {
		if _, stays := next.byName[name]; !stays {
			e.retired.merge(*traffic)
			delete(e.classMetrics, name)
		}
	}
	for name := range next.byName {
		if e.classMetrics[name] == nil {
			e.classMetrics[name] = &Traffic{}
		}
	}
	handoffs := e.queues.EstablishOrder(func(packet classify.PacketEnvelope) string {
		return next.table.Lookup(packet).Class.Name
	}, e.generation+1)
	e.current, e.ledger, e.scheduler = next, budget, schedule
	e.generation++
	e.events.append(Event{At: now, Kind: EventReload, Generation: e.generation})
	for _, handoff := range handoffs {
		e.events.append(Event{At: now, Kind: EventHandoff, Generation: e.generation, Handoff: &handoff})
	}
	e.notifyAdmissions()
	e.notifyScheduler()
	return e.generation, nil
}

func (e *Engine) Pause() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ledger.Paused() {
		return nil
	}
	now := e.clock.Now()
	if err := e.ledger.Pause(now); err != nil {
		return err
	}
	e.events.append(Event{At: now, Kind: EventPause, Generation: e.generation})
	e.notifyScheduler()
	return nil
}

func (e *Engine) Resume() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ledger.Paused() {
		return nil
	}
	now := e.clock.Now()
	if err := e.ledger.Resume(now); err != nil {
		return err
	}
	e.events.append(Event{At: now, Kind: EventResume, Generation: e.generation})
	e.notifyScheduler()
	return nil
}
