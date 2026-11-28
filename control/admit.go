package control

import (
	"context"
	"fmt"
	"time"

	"fairlink/classify"
	"fairlink/link"
	"fairlink/queues"
)

type Admission struct {
	Reason  queues.Reason  `json:"reason"`
	QueueID uint64         `json:"queue_id,omitempty"`
	Match   classify.Match `json:"match"`
	Evicted int            `json:"evicted,omitempty"`
}

// AdmitV1 wraps an envelope into a version 1 frame and admits it. It keeps
// the envelope-based entry point for callers and tests that do not carry
// wire bytes.
func (e *Engine) AdmitV1(packet classify.PacketEnvelope) (Admission, error) {
	frame, err := link.V1Frame(packet)
	if err != nil {
		return Admission{}, err
	}
	return e.Admit(frame)
}

// Admit classifies and queues a complete wire frame. Byte accounting uses
// the frame's actual forwarded size, including any v2 CRC32C trailer.
func (e *Engine) Admit(frame link.Frame) (Admission, error) {
	return e.submit(context.Background(), frame, false)
}

// Submit waits only for backpressure outcomes. A retry is classified using
// the configuration active when it actually joins a queue.
func (e *Engine) Submit(ctx context.Context, frame link.Frame) (Admission, error) {
	return e.submit(ctx, frame, true)
}

func (e *Engine) submit(ctx context.Context, frame link.Frame, allowWait bool) (Admission, error) {
	if err := frame.Validate(); err != nil {
		return Admission{}, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	waited := false
	defer func() {
		if waited {
			e.waiting--
		}
	}()

	for {
		if !e.admissionOpen {
			return Admission{}, ErrAdmissionClosed
		}
		now := e.clock.Now()
		match := e.current.table.Lookup(frame.PacketEnvelope)
		if err := ctx.Err(); err != nil {
			e.recordAdmission(frame, match, now, queues.Verdict{Reason: queues.BackpressureExpired}, waited)
			return Admission{Reason: queues.BackpressureExpired, Match: match}, err
		}
		verdict, err := e.queues.Enqueue(frame, match, now)
		if err != nil {
			return Admission{}, fmt.Errorf("enqueue frame: %w", err)
		}
		if !verdict.Reason.WouldBlock() || !allowWait {
			e.recordAdmission(frame, match, now, verdict, waited)
			return Admission{Reason: verdict.Reason, QueueID: verdict.ID, Match: match, Evicted: len(verdict.Evicted)}, nil
		}

		if !waited {
			waited = true
			e.waiting++
		}
		changed := e.changed
		e.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		e.mu.Lock()
	}
}

func (e *Engine) recordAdmission(frame link.Frame, match classify.Match, now time.Time, verdict queues.Verdict, waited bool) {
	class := e.classMetrics[match.Class.Name]
	size := frame.Size()
	e.totals.Received.add(size)
	class.Received.add(size)
	if waited {
		e.totals.Waited++
		class.Waited++
	}
	slot := queues.QueueSlot{ID: verdict.ID, Frame: frame, Match: match, QueuedAt: now}
	if verdict.Reason != queues.Admitted {
		e.recordDrop(slot, now, 0, verdict.Reason, nil)
		return
	}
	e.totals.Enqueued.add(size)
	class.Enqueued.add(size)
	for _, evicted := range verdict.Evicted {
		e.recordDrop(evicted, now, 0, queues.EvictedHead, nil)
	}
	e.packetEvent(now, EventEnqueued, slot, 0, "", nil)
	if len(verdict.Evicted) != 0 {
		e.notifyAdmissions()
	}
	e.notifyScheduler()
}
