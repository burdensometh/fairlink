package control

import (
	"sort"
	"time"

	"fairlink/classify"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
	"fairlink/scheduler"
)

type Volume struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

func (v *Volume) add(bytes int) {
	v.Packets++
	v.Bytes += uint64(bytes)
}

func (v *Volume) merge(other Volume) {
	v.Packets += other.Packets
	v.Bytes += other.Bytes
}

type Traffic struct {
	Received     Volume                   `json:"received"`
	Enqueued     Volume                   `json:"enqueued"`
	Sent         Volume                   `json:"sent"`
	Dropped      map[queues.Reason]Volume `json:"dropped"`
	FailedWrites uint64                   `json:"failed_writes"`
	Retries      uint64                   `json:"retries"`
	Waited       uint64                   `json:"waited"`
}

func (t *Traffic) drop(reason queues.Reason, bytes int) {
	if t.Dropped == nil {
		t.Dropped = make(map[queues.Reason]Volume)
	}
	total := t.Dropped[reason]
	total.add(bytes)
	t.Dropped[reason] = total
}

func (t *Traffic) merge(other Traffic) {
	t.Received.merge(other.Received)
	t.Enqueued.merge(other.Enqueued)
	t.Sent.merge(other.Sent)
	t.FailedWrites += other.FailedWrites
	t.Retries += other.Retries
	t.Waited += other.Waited
	for reason, volume := range other.Dropped {
		if t.Dropped == nil {
			t.Dropped = make(map[queues.Reason]Volume)
		}
		total := t.Dropped[reason]
		total.merge(volume)
		t.Dropped[reason] = total
	}
}

func (t Traffic) clone() Traffic {
	copy := make(map[queues.Reason]Volume, len(t.Dropped))
	for key, value := range t.Dropped {
		copy[key] = value
	}
	t.Dropped = copy
	return t
}

type ClassMetrics struct {
	Class     string  `json:"class"`
	Lifetime  Traffic `json:"lifetime"`
	SentShare float64 `json:"sent_byte_share"`
}

type RoundTotals struct {
	Steps          uint64 `json:"steps"`
	Visited        uint64 `json:"visited"`
	Empty          uint64 `json:"empty"`
	PacingBlocked  uint64 `json:"pacing_blocked"`
	RootHeld       uint64 `json:"root_held"`
	GroupDeferred  uint64 `json:"group_deferred"`
	RetryBlocked   uint64 `json:"retry_blocked"`
	DeficitBlocked uint64 `json:"deficit_blocked"`
}

func (t *RoundTotals) record(round scheduler.SchedulerRound) {
	t.Steps++
	t.Visited += uint64(round.Visits)
	t.Empty += uint64(round.Empty)
	t.PacingBlocked += uint64(round.PacingBlocked)
	t.RootHeld += uint64(round.RootHeld)
	t.GroupDeferred += uint64(round.GroupDeferred)
	t.RetryBlocked += uint64(round.RetryBlocked)
	t.DeficitBlocked += uint64(round.DeficitBlocked)
}

type Snapshot struct {
	At            time.Time                 `json:"at"`
	Generation    uint64                    `json:"generation"`
	Paused        bool                      `json:"paused"`
	AdmissionOpen bool                      `json:"admission_open"`
	Totals        Traffic                   `json:"totals"`
	Retired       Traffic                   `json:"retired_classes"`
	Malformed     Volume                    `json:"malformed"`
	CRCFailures   Volume                    `json:"crc_failures"`
	Waiting       int                       `json:"waiting_admissions"`
	Backlog       queues.Depth              `json:"backlog"`
	Queues        []queues.ClassDepth       `json:"queues"`
	Classes       []ClassMetrics            `json:"classes"`
	Ledger        []pacer.Balance           `json:"ledger"`
	Scheduler     scheduler.State           `json:"scheduler"`
	Rounds        RoundTotals               `json:"rounds"`
	LastRound     *scheduler.SchedulerRound `json:"last_round,omitempty"`
	EventCursor   uint64                    `json:"event_cursor"`
}

type EventKind string

const (
	EventEnqueued EventKind = "enqueue"
	EventDrop     EventKind = "drop"
	EventRetry    EventKind = "retry"
	EventSend     EventKind = "send"
	EventPause    EventKind = "pause"
	EventResume   EventKind = "resume"
	EventReload   EventKind = "reload"
)

type Event struct {
	ID         uint64             `json:"id"`
	At         time.Time          `json:"at"`
	Kind       EventKind          `json:"kind"`
	Generation uint64             `json:"generation"`
	Packet     *PacketEvent       `json:"packet,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	Feedback   *link.LinkFeedback `json:"feedback,omitempty"`
}

type PacketEvent struct {
	QueueID     uint64            `json:"queue_id,omitempty"`
	Round       uint64            `json:"round,omitempty"`
	Class       string            `json:"class"`
	Group       string            `json:"group"`
	Priority    classify.Priority `json:"priority"`
	Version     uint8             `json:"wire_version"`
	Mark        uint8             `json:"mark"`
	Digest      string            `json:"payload_sha256,omitempty"`
	Sequence    uint64            `json:"sequence"`
	Flow        string            `json:"flow"`
	Bytes       int               `json:"bytes"`
	Attempt     int               `json:"attempt,omitempty"`
	QueuedForNS int64             `json:"queued_for_ns,omitempty"`
}

func (e *Engine) packetEvent(now time.Time, kind EventKind, slot queues.QueueSlot, round uint64, reason string, feedback *link.LinkFeedback) {
	frame := slot.Frame
	var digest string
	if kind == EventSend {
		digest = link.PayloadDigest(frame.Body)
	}
	e.events.append(Event{
		At: now, Kind: kind, Generation: slot.Match.Generation,
		Reason: reason, Feedback: feedback,
		Packet: &PacketEvent{
			QueueID: slot.ID, Round: round, Class: slot.Match.Class.Name,
			Group: slot.Match.Class.Group, Priority: slot.Match.Class.Priority,
			Version: frame.Version, Mark: uint8(frame.Mark), Digest: digest, Sequence: frame.Sequence, Flow: frame.Flow, Bytes: frame.Size(),
			Attempt: slot.Attempts, QueuedForNS: max(0, now.Sub(slot.QueuedAt).Nanoseconds()),
		},
	})
}

const EventCapacity = 2048

type history struct {
	next  uint64
	slots [EventCapacity]Event
}

func (h *history) append(event Event) {
	h.next++
	event.ID = h.next
	h.slots[(event.ID-1)%EventCapacity] = event
}

type HistoryPage struct {
	Events    []Event `json:"events"`
	Cursor    uint64  `json:"cursor"`
	Latest    uint64  `json:"latest"`
	Truncated bool    `json:"truncated"`
}

func (h *history) page(after uint64, limit int) HistoryPage {
	limit = max(1, min(limit, EventCapacity))
	after = min(after, h.next)
	oldest := h.next - min(h.next, EventCapacity)
	result := HistoryPage{
		Events: make([]Event, 0, min(limit, int(h.next-max(oldest, after)))),
		Cursor: max(oldest, after), Latest: h.next, Truncated: after < oldest,
	}
	for len(result.Events) < limit && result.Cursor < h.next {
		current := h.slots[result.Cursor%EventCapacity]
		if current.Packet != nil {
			packet := *current.Packet
			current.Packet = &packet
		}
		if current.Feedback != nil {
			feedback := *current.Feedback
			current.Feedback = &feedback
		}
		result.Events = append(result.Events, current)
		result.Cursor++
	}
	return result
}

func (e *Engine) History(after uint64, limit int) HistoryPage {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.events.page(after, limit)
}

func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock.Now()

	classes := make([]ClassMetrics, 0, len(e.classMetrics))
	for name, traffic := range e.classMetrics {
		metrics := ClassMetrics{Class: name, Lifetime: traffic.clone()}
		if e.totals.Sent.Bytes != 0 {
			metrics.SentShare = float64(traffic.Sent.Bytes) / float64(e.totals.Sent.Bytes)
		}
		classes = append(classes, metrics)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i].Class < classes[j].Class })
	var lastRound *scheduler.SchedulerRound
	if e.lastRound.Number != 0 {
		copy := e.lastRound
		lastRound = &copy
	}
	return Snapshot{
		At: now, Generation: e.generation, Paused: e.ledger.Paused(), AdmissionOpen: e.admissionOpen,
		Totals: e.totals.clone(), Retired: e.retired.clone(), Malformed: e.malformed, CRCFailures: e.crcFailures,
		Waiting: e.waiting,
		Backlog: e.queues.Depth(), Queues: e.queues.Snapshot(now), Classes: classes,
		Ledger: e.ledger.Snapshot(now), Scheduler: e.scheduler.Snapshot(), Rounds: e.roundTotals,
		LastRound: lastRound, EventCursor: e.events.next,
	}
}

func (e *Engine) RecordMalformed(bytes int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.malformed.add(max(0, bytes))
}

// RecordCRCFailure meters a v2 datagram whose CRC32C checksum did not match.
// It is counted before classification: the datagram never enters a queue and
// never earns or consumes send eligibility.
func (e *Engine) RecordCRCFailure(bytes int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.crcFailures.add(max(0, bytes))
}
