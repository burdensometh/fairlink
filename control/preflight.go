package control

import (
	"fmt"
	"math"

	"fairlink/queues"
)

// ConflictKind names the category of a preflight backlog conflict.
type ConflictKind string

const (
	// ConflictLimits marks new packet or byte caps that cannot hold the backlog.
	ConflictLimits ConflictKind = "limits"
	// ConflictRemoveClass marks a class removal that queued packets block.
	ConflictRemoveClass ConflictKind = "remove_class"
	// ConflictRegroup marks a group or priority change that queued packets block.
	ConflictRegroup ConflictKind = "regroup"
)

// PreflightConflict is one way a candidate configuration disagrees with the
// queued backlog. Class is empty for global limits.
type PreflightConflict struct {
	Kind    ConflictKind `json:"kind"`
	Class   string       `json:"class,omitempty"`
	Details string       `json:"details"`
}

// Preflight is the read-only verdict for a candidate configuration. The
// generation and event cursor together are the validation version the verdict
// was computed against: the cursor advances on every queued change, so the
// verdict is stale as soon as either value moves. Reload re-judges every
// commit against the live state, and a commit that conflicts after a passing
// preflight keeps the active configuration and reports the actual conflict.
type Preflight struct {
	Generation  uint64              `json:"generation"`
	EventCursor uint64              `json:"event_cursor"`
	Backlog     queues.Depth        `json:"backlog"`
	Committable bool                `json:"committable"`
	Conflicts   []PreflightConflict `json:"conflicts,omitempty"`
	Error       string              `json:"error,omitempty"`
}

// Preflight judges a candidate configuration against the live generation and
// backlog exactly as Reload would, but commits nothing. The check is
// read-only: it never appends to the event history, never moves token
// balances, and never changes a queue. A zero expected generation skips the
// compare-and-swap check, as in Reload.
func (e *Engine) Preflight(config Config, expected uint64) Preflight {
	e.mu.Lock()
	defer e.mu.Unlock()
	report := Preflight{
		Generation:  e.generation,
		EventCursor: e.events.next,
		Backlog:     e.queues.Depth(),
	}
	if expected != 0 && expected != e.generation {
		report.Error = ErrGeneration.Error()
		return report
	}
	if e.generation == math.MaxUint64 {
		report.Error = "generation space exhausted"
		return report
	}
	next, err := config.compile(e.generation + 1)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	conflicts, err := e.backlogConflicts(config, next)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	report.Conflicts = conflicts
	if len(conflicts) != 0 {
		return report
	}
	now := e.clock.Now()
	if _, err := e.ledger.Reconfigured(next.topology, now); err != nil {
		report.Error = err.Error()
		return report
	}
	if _, err := e.scheduler.Reconfigured(next.classes, config.Scheduler); err != nil {
		report.Error = err.Error()
		return report
	}
	report.Committable = true
	return report
}

// backlogConflicts lists every way the candidate disagrees with the queued
// backlog, in the order Reload reports them. The engine lock must be held. A
// non-nil error is a validation failure, not a backlog conflict.
func (e *Engine) backlogConflicts(config Config, next *compiledConfig) ([]PreflightConflict, error) {
	var conflicts []PreflightConflict
	for _, entry := range e.current.config.Classes {
		name := entry.Name
		nextClass, stays := next.byName[name]
		if stays && nextClass != entry.FlowClass && e.queues.Pending(name) {
			conflicts = append(conflicts, PreflightConflict{
				Kind:    ConflictRegroup,
				Class:   name,
				Details: fmt.Sprintf("class %q cannot change group or priority", name),
			})
		}
	}
	queueConflicts, err := e.queues.ReconfigureConflicts(config.GlobalQueue, next.policies)
	if err != nil {
		return nil, err
	}
	for _, conflict := range queueConflicts {
		kind := ConflictLimits
		if conflict.Kind == queues.ConflictRemove {
			kind = ConflictRemoveClass
		}
		conflicts = append(conflicts, PreflightConflict{
			Kind:    kind,
			Class:   conflict.Queue,
			Details: conflict.Detail,
		})
	}
	return conflicts, nil
}
