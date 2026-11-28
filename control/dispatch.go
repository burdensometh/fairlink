package control

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"fairlink/link"
	"fairlink/queues"
	"fairlink/scheduler"
)

type Outcome string

const (
	Idle    Outcome = "idle"
	Held    Outcome = "paused"
	Sent    Outcome = "sent"
	Retried Outcome = "retry"
	Dropped Outcome = "dropped"
)

type StepResult struct {
	Outcome  Outcome                   `json:"outcome"`
	WakeAt   time.Time                 `json:"wake_at,omitempty"`
	Round    *scheduler.SchedulerRound `json:"round,omitempty"`
	Feedback *link.LinkFeedback        `json:"feedback,omitempty"`
}

func (e *Engine) Step(ctx context.Context) (StepResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ownedLoop {
		return StepResult{}, errors.New("scheduler loop already owns the engine")
	}
	return e.step(ctx)
}

func (e *Engine) step(ctx context.Context) (StepResult, error) {
	if err := ctx.Err(); err != nil {
		return StepResult{}, err
	}
	if e.ledger.Paused() {
		return StepResult{Outcome: Held}, nil
	}

	now := e.clock.Now()
	expired := e.queues.Expire(now)
	if len(expired) != 0 {
		// An expired packet is retired at the next processable instant and is
		// reported on its own, before the scheduler is consulted, so it never
		// consumes a send turn or rate allowance.
		for _, slot := range expired {
			e.recordDrop(slot, now, e.lastRound.Number, queues.ResidencyExpired, nil)
		}
		e.notifyAdmissions()
		return StepResult{Outcome: Dropped, WakeAt: e.queues.NextExpiry(now)}, nil
	}

	selection, round, err := e.scheduler.Choose(e.queues, e.ledger, now)
	e.roundTotals.record(round)
	e.lastRound = round
	result := StepResult{Outcome: Idle, WakeAt: round.WakeAt, Round: &round}
	if err != nil || selection == nil {
		if next := e.queues.NextExpiry(now); !next.IsZero() && (result.WakeAt.IsZero() || next.Before(result.WakeAt)) {
			result.WakeAt = next
		}
		return result, err
	}
	slot := selection.Slot
	class := slot.Match.Class
	attempt := Attempt{
		QueueID: slot.ID, Class: class.Name, Flow: slot.Packet.Flow, Sequence: slot.Packet.Sequence,
		Generation: slot.Match.Generation, Round: round.Number, Number: slot.Attempts + 1,
	}

	feedback, err := e.transmit(ctx, slot, attempt, now)
	if err != nil {
		return result, err
	}
	result.Feedback = &feedback
	result.WakeAt = time.Time{}
	outcome, err := e.finalize(selection, attempt, feedback, e.clock.Now())
	result.Outcome = outcome
	return result, err
}

func (e *Engine) transmit(ctx context.Context, slot queues.QueueSlot, attempt Attempt, now time.Time) (link.LinkFeedback, error) {
	if e.hooks.BeforeTake != nil {
		if err := e.hooks.BeforeTake(attempt); err != nil {
			return link.LinkFeedback{Status: link.Retryable, Reason: "take-interrupted", At: now}, nil
		}
	}

	class := slot.Match.Class
	size := slot.Packet.Size()
	ticket, ready, err := e.ledger.Reserve(class.Group, class.Name, size, now)
	if err != nil {
		return link.LinkFeedback{}, err
	}
	if ticket == nil {
		return link.LinkFeedback{}, fmt.Errorf("selected queue %q before reservation time %s", class.Name, ready)
	}

	var feedback link.LinkFeedback
	interrupted := e.hooks.AfterReserve != nil && e.hooks.AfterReserve(attempt) != nil
	if interrupted {
		feedback = link.LinkFeedback{Status: link.Retryable, Reason: "reservation-interrupted", At: now}
	} else {
		feedback = e.sender.Send(ctx, slot.Packet).Normalize(size)
	}
	if feedback.At.IsZero() {
		feedback.At = now
	}
	if e.hooks.AfterFeedback != nil {
		e.hooks.AfterFeedback(attempt, feedback)
	}
	err = e.ledger.Settle(ticket, feedback.Status == link.Accepted)
	return feedback, err
}

func (e *Engine) finalize(selection *scheduler.Selection, attempt Attempt, feedback link.LinkFeedback, now time.Time) (Outcome, error) {
	slot := selection.Slot
	className := slot.Match.Class.Name
	classTraffic := e.classMetrics[className]
	accepted := feedback.Status == link.Accepted
	slot.Attempts = attempt.Number
	switch {
	case accepted:
		if _, err := e.queues.Finish(className, slot.ID); err != nil {
			return "", err
		}
		e.totals.Sent.add(feedback.Bytes)
		classTraffic.Sent.add(feedback.Bytes)
		e.packetEvent(now, EventSend, slot, attempt.Round, "", &feedback)
		e.notifyAdmissions()
	case feedback.Status == link.Retryable && attempt.Number <= e.current.config.Scheduler.RetryLimit:
		retryAt := now.Add(e.current.config.Scheduler.RetryDelay(attempt.Number))
		if _, err := e.queues.Retry(className, slot.ID, retryAt); err != nil {
			return "", err
		}
		e.recordFailure(classTraffic)
		e.totals.Retries++
		classTraffic.Retries++
		e.packetEvent(now, EventRetry, slot, attempt.Round, feedback.Reason, &feedback)
		return Retried, e.scheduler.Settle(selection, false, true)
	default:
		if _, err := e.queues.Finish(className, slot.ID); err != nil {
			return "", err
		}
		e.recordFailure(classTraffic)
		e.recordDrop(slot, now, attempt.Round, queues.TransportRejected, &feedback)
		e.notifyAdmissions()
	}

	outcome := Dropped
	if accepted {
		outcome = Sent
	}
	return outcome, e.scheduler.Settle(selection, accepted, e.queues.Pending(className))
}

func (e *Engine) recordFailure(class *Traffic) {
	e.totals.FailedWrites++
	class.FailedWrites++
}

func (e *Engine) recordDrop(slot queues.QueueSlot, now time.Time, round uint64, reason queues.Reason, feedback *link.LinkFeedback) {
	size := slot.Packet.Size()
	e.totals.drop(reason, size)
	e.classMetrics[slot.Match.Class.Name].drop(reason, size)
	e.packetEvent(now, EventDrop, slot, round, string(reason), feedback)
}

// Run owns the scheduler until ctx ends or admission is closed and the backlog
// is empty. Manual clock clients drive progress through Step.
func (e *Engine) Run(ctx context.Context) error {
	e.mu.Lock()
	if e.ownedLoop {
		e.mu.Unlock()
		return errors.New("scheduler loop already running")
	}
	e.ownedLoop = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.ownedLoop = false
		e.mu.Unlock()
	}()

	work := 0
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		e.mu.Lock()
		done := !e.admissionOpen && e.queues.Depth().Packets == 0
		if done {
			e.mu.Unlock()
			return nil
		}
		result, err := e.step(ctx)
		batchSize := e.current.config.Scheduler.BatchSize
		delay := result.WakeAt.Sub(e.clock.Now())
		e.mu.Unlock()
		if err != nil {
			return err
		}
		if result.Outcome == Sent || result.Outcome == Dropped || result.Outcome == Retried {
			work++
			if work >= batchSize {
				work = 0
				runtime.Gosched()
			}
			continue
		}

		work = 0
		var ticker <-chan time.Time
		if !result.WakeAt.IsZero() {
			if delay <= 0 {
				continue
			}
			if timer == nil {
				timer = time.NewTimer(delay)
			} else {
				timer.Reset(delay)
			}
			ticker = timer.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-e.runnable:
		case <-ticker:
		}
		if ticker != nil {
			// Go 1.23 timers guarantee Stop/Reset exclude stale receives.
			timer.Stop()
		}
	}
}
