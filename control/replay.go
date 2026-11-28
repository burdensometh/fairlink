package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

const (
	ScenarioVersion    = 1
	MaxScenarioBytes   = 512 << 10
	MaxScenarioActions = 4096
	MaxReplayWork      = 200_000
)

type ActionKind string

const (
	ActionAdmit   ActionKind = "admit"
	ActionAdvance ActionKind = "advance"
	ActionPump    ActionKind = "pump"
	ActionDrain   ActionKind = "drain"
	ActionPause   ActionKind = "pause"
	ActionResume  ActionKind = "resume"
	ActionReload  ActionKind = "reload"
)

type Scenario struct {
	Version int       `json:"version"`
	Start   time.Time `json:"start"`
	Actions []Action  `json:"actions"`
}

type Action struct {
	Kind             ActionKind `json:"op"`
	First            int        `json:"first,omitempty"`
	Count            int        `json:"count,omitempty"`
	Millis           int        `json:"ms,omitempty"`
	Budget           int        `json:"budget,omitempty"`
	Config           string     `json:"config,omitempty"`
	ExpectGeneration uint64     `json:"expect_generation,omitempty"`
}

func ReadScenario(reader io.Reader) (Scenario, error) {
	limited := &io.LimitedReader{R: reader, N: MaxScenarioBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var scenario Scenario
	if err := decoder.Decode(&scenario); err != nil {
		return Scenario{}, fmt.Errorf("decode scenario: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Scenario{}, fmt.Errorf("scenario must contain exactly one JSON document")
	}
	if limited.N == 0 {
		return Scenario{}, fmt.Errorf("scenario exceeds %d bytes", MaxScenarioBytes)
	}
	return scenario, scenario.validate()
}

func (s Scenario) validate() error {
	if s.Version != ScenarioVersion || s.Start.IsZero() || s.Start.Year() < 1970 || s.Start.Year() > 9998 {
		return fmt.Errorf("scenario must specify version 1 and a start timestamp from 1970 through 9998")
	}
	if len(s.Actions) == 0 || len(s.Actions) > MaxScenarioActions {
		return fmt.Errorf("scenario must have 1–%d actions", MaxScenarioActions)
	}
	for i, action := range s.Actions {
		if err := action.validate(); err != nil {
			return fmt.Errorf("scenario action %d: %w", i+1, err)
		}
	}
	return nil
}

func (a Action) validate() error {
	check := Action{Kind: a.Kind}
	switch a.Kind {
	case ActionAdmit:
		if a.First < 0 || a.Count < 1 {
			return errors.New("admit needs a zero-based first index and positive count")
		}
		check.First, check.Count = a.First, a.Count
	case ActionAdvance:
		if a.Millis < 1 || a.Millis > 60*60*1_000 {
			return errors.New("advance must move 1–3600000 milliseconds")
		}
		check.Millis = a.Millis
	case ActionPump, ActionDrain:
		if a.Budget < 1 || a.Budget > MaxReplayWork {
			return errors.New("dispatch requires a positive bounded work budget")
		}
		check.Budget = a.Budget
		if a.Kind == ActionDrain {
			if a.Millis < 1 || a.Millis > 60*60*1_000 {
				return errors.New("drain requires a 1–3600000 millisecond limit")
			}
			check.Millis = a.Millis
		}
	case ActionPause, ActionResume:
	case ActionReload:
		if !classify.ValidName(a.Config) {
			return errors.New("reload needs a configuration name")
		}
		check.Config, check.ExpectGeneration = a.Config, a.ExpectGeneration
	default:
		return fmt.Errorf("unknown operation %q", a.Kind)
	}
	if check != a {
		return fmt.Errorf("operation %q contains unrelated parameters", a.Kind)
	}
	return nil
}

type ActionResult struct {
	Index        int             `json:"index"`
	Kind         ActionKind      `json:"op"`
	At           time.Time       `json:"at"`
	Generation   uint64          `json:"generation"`
	Backlog      queues.Depth    `json:"backlog"`
	Admissions   []Admission     `json:"admissions,omitempty"`
	Outcomes     map[Outcome]int `json:"outcomes,omitempty"`
	WakeAt       *time.Time      `json:"wake_at,omitempty"`
	LimitReached bool            `json:"limit_reached,omitempty"`
}

type ReplayReport struct {
	Actions []ActionResult `json:"actions"`
	Final   Snapshot       `json:"final"`
	History HistoryPage    `json:"history"`
}

// FrameSource yields replay input frames by their zero-based fixture index.
// Frames can be requested in any order and more than once, so a source may
// re-read records from backing storage instead of retaining every payload.
// Each returned packet is owned by the caller.
type FrameSource interface {
	Len() int
	At(index int) (classify.PacketEnvelope, error)
}

func (s Scenario) CheckInputs(frames FrameSource, replacements map[string]Config) error {
	if err := s.validate(); err != nil {
		return err
	}
	work := 0
	for i, action := range s.Actions {
		switch action.Kind {
		case ActionAdmit:
			if action.First > frames.Len() || action.Count > frames.Len()-action.First {
				return fmt.Errorf("action %d: admit range is outside the fixture", i+1)
			}
			if action.Count > MaxReplayWork-work {
				return fmt.Errorf("action %d: replay exceeds the total work budget", i+1)
			}
			work += action.Count
			for index := action.First; index < action.First+action.Count; index++ {
				packet, err := frames.At(index)
				if err != nil {
					return fmt.Errorf("action %d: %w", i+1, err)
				}
				if err := packet.Validate(); err != nil {
					return fmt.Errorf("action %d: %w", i+1, err)
				}
			}
		case ActionPump, ActionDrain:
			if action.Budget > MaxReplayWork-work {
				return fmt.Errorf("action %d: replay exceeds the total work budget", i+1)
			}
			work += action.Budget
		case ActionReload:
			config, found := replacements[action.Config]
			if !found {
				return fmt.Errorf("action %d: missing replacement configuration %q", i+1, action.Config)
			}
			if err := config.Check(); err != nil {
				return fmt.Errorf("action %d: %w", i+1, err)
			}
		}
	}
	return nil
}

// Replay drives the engine through the scenario, pulling admitted frames
// from the source only when an action needs them.
func Replay(ctx context.Context, engine *Engine, clock *pacer.ManualClock, scenario Scenario, frames FrameSource, replacements map[string]Config) (ReplayReport, error) {
	if engine == nil || clock == nil || engine.clock != clock || !clock.Now().Equal(scenario.Start) {
		return ReplayReport{}, fmt.Errorf("engine must use a manual clock initialized at scenario start")
	}
	if err := scenario.CheckInputs(frames, replacements); err != nil {
		return ReplayReport{}, err
	}
	report := ReplayReport{Actions: make([]ActionResult, 0, len(scenario.Actions))}
	var runErr error
	for i, action := range scenario.Actions {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		result := ActionResult{Index: i + 1, Kind: action.Kind}
		err := replayAction(ctx, engine, clock, action, frames, replacements, &result)
		result.At = clock.Now()
		engine.mu.Lock()
		result.Generation, result.Backlog = engine.generation, engine.queues.Depth()
		engine.mu.Unlock()
		report.Actions = append(report.Actions, result)
		if err != nil {
			runErr = fmt.Errorf("action %d (%s): %w", i+1, action.Kind, err)
			break
		}
	}
	report.Final = engine.Snapshot()
	report.History = engine.History(0, EventCapacity)
	return report, runErr
}

func replayAction(ctx context.Context, engine *Engine, clock *pacer.ManualClock, action Action, frames FrameSource, replacements map[string]Config, result *ActionResult) error {
	switch action.Kind {
	case ActionAdmit:
		for index := action.First; index < action.First+action.Count; index++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			packet, err := frames.At(index)
			if err != nil {
				return err
			}
			admission, err := engine.Admit(packet)
			if err != nil {
				return err
			}
			result.Admissions = append(result.Admissions, admission)
		}
	case ActionAdvance:
		_, err := clock.Advance(time.Duration(action.Millis) * time.Millisecond)
		return err
	case ActionPump:
		return pump(ctx, engine, clock, action.Budget, time.Time{}, result)
	case ActionDrain:
		deadline := clock.Now().Add(time.Duration(action.Millis) * time.Millisecond)
		return pump(ctx, engine, clock, action.Budget, deadline, result)
	case ActionPause:
		return engine.Pause()
	case ActionResume:
		return engine.Resume()
	case ActionReload:
		_, err := engine.Reload(replacements[action.Config], action.ExpectGeneration)
		return err
	}
	return nil
}

func pump(ctx context.Context, engine *Engine, clock *pacer.ManualClock, budget int, deadline time.Time, result *ActionResult) error {
	result.Outcomes = make(map[Outcome]int)
	for range budget {
		step, err := engine.Step(ctx)
		if err != nil {
			return err
		}
		result.Outcomes[step.Outcome]++
		if !step.WakeAt.IsZero() {
			at := step.WakeAt
			result.WakeAt = &at
		} else {
			result.WakeAt = nil
		}
		if step.Outcome == Held {
			return nil
		}
		if step.Outcome != Idle {
			continue
		}
		if deadline.IsZero() || step.WakeAt.IsZero() {
			return nil
		}
		if step.WakeAt.After(deadline) {
			result.LimitReached = true
			return nil
		}
		delta := step.WakeAt.Sub(clock.Now())
		if delta <= 0 {
			return errors.New("scheduler returned a non-future wake time")
		}
		if _, err := clock.Advance(delta); err != nil {
			return err
		}
	}
	result.LimitReached = true
	return nil
}
