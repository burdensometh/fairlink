package queues

import (
	"errors"
	"testing"
	"time"

	"fairlink/classify"
)

func TestEvictionIsAtomicAcrossClassAndGlobalLimits(t *testing.T) {
	policies := map[string]Policy{
		"a": {Limits: Limits{Packets: 2, Bytes: 128}, Overflow: DropHead},
		"b": {Limits: Limits{Packets: 4, Bytes: 128}, Overflow: DropTail},
	}
	global := Limits{Packets: 4, Bytes: 72}
	q, err := New(global, policies)
	if err != nil {
		t.Fatal(err)
	}
	match := func(name string) classify.Match {
		return classify.Match{Class: classify.FlowClass{Name: name}, Generation: 1}
	}
	enqueue := func(name string, seq uint64, body int) Verdict {
		t.Helper()
		r, err := q.Enqueue(classify.PacketEnvelope{Flow: name, Sequence: seq, Body: make([]byte, body)}, match(name), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	old := enqueue("a", 1, 0)
	enqueue("b", 1, 37)
	verdict := enqueue("a", 2, 12)
	if verdict.Reason != GlobalLimit || len(verdict.Evicted) != 0 {
		t.Fatalf("partial eviction: %+v", verdict)
	}
	if front, _ := q.Peek("a"); front.ID != old.ID {
		t.Fatal("head changed before a failed admission")
	}
	verdict = enqueue("a", 3, 0)
	if verdict.Reason != Admitted || len(verdict.Evicted) != 1 || verdict.Evicted[0].ID != old.ID {
		t.Fatalf("unexpected eviction: %+v", verdict)
	}
	if _, err := q.Finish("a", old.ID); !errors.Is(err, ErrLease) {
		t.Fatalf("stale queue ID consumed successor: %v", err)
	}
	if q.Depth() != (Depth{Packets: 2, Bytes: 71}) {
		t.Fatalf("bad depth %+v", q.Depth())
	}
}

func TestRetryPreservesOrderAndReloadChecksBacklog(t *testing.T) {
	policy := Policy{Limits: Limits{Packets: 1, Bytes: 100}, Overflow: Backpressure}
	global := Limits{Packets: 2, Bytes: 200}
	q, err := New(global, map[string]Policy{"a": policy})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{3}
	match := classify.Match{Class: classify.FlowClass{Name: "a"}, Generation: 4}
	packet := classify.PacketEnvelope{Flow: "a", Body: payload}
	old, err := q.Enqueue(packet, match, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	payload[0] = 0
	blocked, _ := q.Enqueue(packet, match, time.Time{})
	if blocked.Reason != WouldBlockClass {
		t.Fatalf("full result %+v", blocked)
	}
	now := time.Now()
	slot, err := q.Retry("a", old.ID, now)
	if err != nil || slot.Attempts != 1 || !slot.RetryAt.Equal(now) || slot.Packet.Body[0] != 3 {
		t.Fatalf("retry lost identity: %+v %v", slot, err)
	}
	if err := q.Reconfigure(global, nil); err == nil {
		t.Fatal("reload silently removed occupied class")
	}
	if _, err := q.Finish("a", old.ID); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconfigure(global, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEnqueueSnapshotsClassDSCP(t *testing.T) {
	policy := Policy{Limits: Limits{Packets: 4, Bytes: 400}, Overflow: Backpressure}
	q, err := New(Limits{Packets: 8, Bytes: 800}, map[string]Policy{"a": policy})
	if err != nil {
		t.Fatal(err)
	}
	match := classify.Match{
		Class:      classify.FlowClass{Name: "a", Group: "g", Priority: classify.Regular, DSCP: 46},
		Generation: 1, EgressDSCP: 46,
	}
	verdict, err := q.Enqueue(classify.PacketEnvelope{Flow: "a", Sequence: 1, Body: []byte{1}}, match, time.Now())
	if err != nil || verdict.Reason != Admitted {
		t.Fatalf("enqueue: %+v %v", verdict, err)
	}
	slot, found := q.Peek("a")
	if !found {
		t.Fatal("queued slot missing")
	}
	if slot.Packet.EgressDSCP != 46 {
		t.Fatalf("queued packet DSCP = %d, want 46", slot.Packet.EgressDSCP)
	}
	// Retrying the same head must preserve the mark captured at enqueue.
	if _, err := q.Retry("a", slot.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if retried, _ := q.Peek("a"); retried.Packet.EgressDSCP != 46 {
		t.Fatalf("retry changed DSCP to %d", retried.Packet.EgressDSCP)
	}

	// A new generation changes the egress mark; the already-queued packet keeps
	// its snapshot while a new arrival takes the current match value.
	nextMatch := match
	nextMatch.Generation = 2
	nextMatch.EgressDSCP = 8
	if _, err := q.Enqueue(classify.PacketEnvelope{Flow: "a", Sequence: 2, Body: []byte{2}}, nextMatch, time.Now()); err != nil {
		t.Fatal(err)
	}
	first, _ := q.Finish("a", slot.ID)
	if first.Packet.EgressDSCP != 46 {
		t.Fatalf("old generation packet changed to DSCP %d", first.Packet.EgressDSCP)
	}
	second, found := q.Peek("a")
	if !found || second.Packet.EgressDSCP != 8 {
		t.Fatalf("new generation packet DSCP = %d, want 8", second.Packet.EgressDSCP)
	}
}
