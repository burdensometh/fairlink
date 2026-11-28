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

func TestResidencyExpiryRemovesOnlyPastDeadlineHeads(t *testing.T) {
	policy := Policy{Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropTail, MaxResidencyMS: 100}
	q, err := New(Limits{Packets: 16, Bytes: 2000}, map[string]Policy{"a": policy})
	if err != nil {
		t.Fatal(err)
	}
	match := classify.Match{Class: classify.FlowClass{Name: "a"}, Generation: 1}
	start := time.Unix(1, 0)
	enqueue := func(seq uint64, at time.Time) uint64 {
		t.Helper()
		verdict, err := q.Enqueue(classify.PacketEnvelope{Flow: "f", Sequence: seq, Body: []byte{1}}, match, at)
		if err != nil || verdict.Reason != Admitted {
			t.Fatalf("enqueue %d: %+v %v", seq, verdict, err)
		}
		return verdict.ID
	}

	old := enqueue(1, start)
	middle := enqueue(2, start.Add(50*time.Millisecond))
	fresh := enqueue(3, start.Add(150*time.Millisecond))

	// The deadline is inclusive: at exactly 100ms the first packet expires.
	expired := q.Expire(start.Add(100 * time.Millisecond))
	if len(expired) != 1 || expired[0].ID != old {
		t.Fatalf("expected only the oldest packet to expire: %+v", expired)
	}
	if front, _ := q.Peek("a"); front.ID != middle {
		t.Fatalf("expiry consumed a newer packet: %+v", front)
	}
	if q.Depth() != (Depth{Packets: 2, Bytes: 2 * (classify.HeaderBytes + 1 + 1)}) {
		t.Fatalf("depth after expiry: %+v", q.Depth())
	}

	// Advancing crosses the second packet's deadline but not the newest one.
	if expired = q.Expire(start.Add(175 * time.Millisecond)); len(expired) != 1 || expired[0].ID != middle {
		t.Fatalf("second expiry: %+v", expired)
	}
	if front, _ := q.Peek("a"); front.ID != fresh {
		t.Fatalf("newest packet lost: %+v", front)
	}
	if next := q.NextExpiry(start.Add(175 * time.Millisecond)); !next.Equal(start.Add(250 * time.Millisecond)) {
		t.Fatalf("next expiry: %s", next)
	}
}

func TestResidencyUnlimitedKeepsPackets(t *testing.T) {
	policy := Policy{Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropTail}
	q, err := New(Limits{Packets: 16, Bytes: 2000}, map[string]Policy{"a": policy})
	if err != nil {
		t.Fatal(err)
	}
	match := classify.Match{Class: classify.FlowClass{Name: "a"}, Generation: 1}
	start := time.Unix(1, 0)
	if _, err := q.Enqueue(classify.PacketEnvelope{Flow: "f", Sequence: 1}, match, start); err != nil {
		t.Fatal(err)
	}
	if expired := q.Expire(start.Add(24 * time.Hour)); len(expired) != 0 {
		t.Fatalf("unlimited queue expired packets: %+v", expired)
	}
	if next := q.NextExpiry(start); !next.IsZero() {
		t.Fatalf("unlimited queue reported a deadline: %s", next)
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
