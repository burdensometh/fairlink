package control

import (
	"context"
	"fmt"
	"time"

	"fairlink/classify"
	"fairlink/queues"
)

type Admission struct {
	Reason  queues.Reason  `json:"reason"`
	QueueID uint64         `json:"queue_id,omitempty"`
	Match   classify.Match `json:"match"`
	Evicted int            `json:"evicted,omitempty"`
}

func (e *Engine) Admit(packet classify.PacketEnvelope) (Admission, error) {
	return e.submit(context.Background(), packet, false)
}

// Submit waits only for backpressure outcomes. A retry is classified using
// the configuration active when it actually joins a queue.
func (e *Engine) Submit(ctx context.Context, packet classify.PacketEnvelope) (Admission, error) {
	return e.submit(ctx, packet, true)
}

func (e *Engine) submit(ctx context.Context, packet classify.PacketEnvelope, allowWait bool) (Admission, error) {
	if err := packet.Validate(); err != nil {
		return Admission{}, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	waited := false
	defer func() {
		if waited {
			e.waiting--
			if !e.admissionOpen {
				// The scheduler may be waiting only for this admission to
				// resolve before it can finish a shutdown drain.
				e.notifyScheduler()
			}
		}
	}()

	for {
		if !e.admissionOpen {
			if !waited {
				return Admission{}, ErrAdmissionClosed
			}
			// The datagram was already decoded and classified and is blocked
			// under backpressure. Shutdown may have won the race to wake it.
			// Give it one last chance to take space released by in-flight
			// dispatch: if it fits, it becomes ordinary backlog and is drained
			// exactly once. Otherwise it terminates with shutdown, accounted
			// separately from a wait timeout.
			now := e.clock.Now()
			match := e.current.table.Lookup(packet)
			verdict, err := e.queues.Enqueue(packet, match, now)
			if err != nil {
				return Admission{}, fmt.Errorf("enqueue packet: %w", err)
			}
			if verdict.Reason != queues.Admitted && verdict.Reason.WouldBlock() {
				e.recordAdmission(packet, match, now, queues.Verdict{Reason: queues.AdmissionClosed}, waited)
				return Admission{Reason: queues.AdmissionClosed, Match: match}, ErrAdmissionClosed
			}
			e.recordAdmission(packet, match, now, verdict, waited)
			return Admission{Reason: verdict.Reason, QueueID: verdict.ID, Match: match, Evicted: len(verdict.Evicted)}, nil
		}
		now := e.clock.Now()
		match := e.current.table.Lookup(packet)
		if err := ctx.Err(); err != nil {
			e.recordAdmission(packet, match, now, queues.Verdict{Reason: queues.BackpressureExpired}, waited)
			return Admission{Reason: queues.BackpressureExpired, Match: match}, err
		}
		verdict, err := e.queues.Enqueue(packet, match, now)
		if err != nil {
			return Admission{}, fmt.Errorf("enqueue packet: %w", err)
		}
		if !verdict.Reason.WouldBlock() || !allowWait {
			e.recordAdmission(packet, match, now, verdict, waited)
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

func (e *Engine) recordAdmission(packet classify.PacketEnvelope, match classify.Match, now time.Time, verdict queues.Verdict, waited bool) {
	class := e.classMetrics[match.Class.Name]
	size := packet.Size()
	e.totals.Received.add(size)
	class.Received.add(size)
	if waited {
		e.totals.Waited++
		class.Waited++
	}
	slot := queues.QueueSlot{ID: verdict.ID, Match: match, Packet: packet, QueuedAt: now}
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
