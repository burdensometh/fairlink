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

func TestOrderedHandoffHoldsOnlyReclassifiedFlow(t *testing.T) {
	policies := map[string]Policy{
		"old": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
		"new": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 16, Bytes: 8192}, policies)
	if err != nil {
		t.Fatal(err)
	}
	q.SetOrdered(true)
	now := time.Unix(1, 0)
	slot := func(class string, id uint64) QueueSlot {
		t.Helper()
		queue := q.classes[class]
		for offset := range queue.ring.count {
			if candidate := queue.ring.at(offset); candidate.ID == id {
				return candidate
			}
		}
		t.Fatalf("slot %d is not queued in %s", id, class)
		return QueueSlot{}
	}
	enqueue := func(class, flow string, generation uint64) QueueSlot {
		t.Helper()
		match := classify.Match{Class: classify.FlowClass{Name: class}, Generation: generation}
		verdict, err := q.Enqueue(classify.PacketEnvelope{Flow: flow, Body: []byte{1}}, match, now)
		if err != nil || verdict.Reason != Admitted {
			t.Fatalf("enqueue %s/%s: %+v %v", class, flow, verdict, err)
		}
		return slot(class, verdict.ID)
	}
	old1 := enqueue("old", "mixed", 1)
	old2 := enqueue("old", "mixed", 1)
	handoffs := q.EstablishOrder(func(p classify.PacketEnvelope) string {
		if p.Flow == "mixed" {
			return "new"
		}
		return "old"
	}, 2)
	if len(handoffs) != 1 || handoffs[0].Flow != "mixed" || handoffs[0].Oldest != 1 {
		t.Fatalf("handoffs: %+v", handoffs)
	}
	mixed := enqueue("new", "mixed", 2)
	other := enqueue("new", "other", 2)
	if !mixed.Held || other.Held {
		t.Fatalf("held flags: mixed=%v other=%v", mixed.Held, other.Held)
	}
	if head, found := q.Peek("new"); !found || head.ID != other.ID {
		t.Fatalf("held flow blocked an unrelated flow: %+v %v", head, found)
	}
	if head, found := q.Peek("old"); !found || head.ID != old1.ID {
		t.Fatalf("legacy stock should remain visible: %+v %v", head, found)
	}
	if _, err := q.Finish("old", old1.ID); err != nil {
		t.Fatal(err)
	}
	if slot, found := q.Peek("new"); !found || slot.ID != other.ID {
		t.Fatalf("mixed released too early: %+v %v", slot, found)
	}
	if !slot("new", mixed.ID).Held {
		t.Fatal("mixed must stay held while a legacy packet remains")
	}
	if _, err := q.Finish("old", old2.ID); err != nil {
		t.Fatal(err)
	}
	if slot, found := q.Peek("new"); !found || slot.ID != mixed.ID {
		t.Fatalf("mixed did not release after legacy drained: %+v %v", slot, found)
	}
	if _, err := q.Finish("new", mixed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Finish("new", other.ID); err != nil {
		t.Fatal(err)
	}
	if len(q.Handoffs()) != 0 || q.Depth() != (Depth{}) {
		t.Fatalf("handoff state survived drain: %+v %+v", q.Handoffs(), q.Depth())
	}
}

func TestOrderedHandoffDisabledKeepsImmediateDispatch(t *testing.T) {
	policies := map[string]Policy{
		"old": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
		"new": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 16, Bytes: 8192}, policies)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0)
	old, _ := q.Enqueue(classify.PacketEnvelope{Flow: "mixed"}, classify.Match{Class: classify.FlowClass{Name: "old"}, Generation: 1}, now)
	q.EstablishOrder(func(classify.PacketEnvelope) string { return "old" }, 2)
	next, _ := q.Enqueue(classify.PacketEnvelope{Flow: "mixed"}, classify.Match{Class: classify.FlowClass{Name: "new"}, Generation: 2}, now)
	if head, found := q.Peek("new"); !found || head.ID != next.ID {
		t.Fatalf("disabled ordering hid a packet: %+v %v", head, found)
	}
	if _, err := q.Finish("new", next.ID); err != nil {
		t.Fatal(err)
	}
	if head, found := q.Peek("old"); !found || head.ID != old.ID {
		t.Fatalf("legacy stock disturbed: %+v %v", head, found)
	}
}

func TestOrderedHandoffChainsAcrossSwitches(t *testing.T) {
	policies := map[string]Policy{
		"a": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
		"b": {Limits: Limits{Packets: 8, Bytes: 4096}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 16, Bytes: 8192}, policies)
	if err != nil {
		t.Fatal(err)
	}
	q.SetOrdered(true)
	now := time.Unix(1, 0)
	send := func(class, flow string, generation uint64) uint64 {
		t.Helper()
		match := classify.Match{Class: classify.FlowClass{Name: class}, Generation: generation}
		verdict, err := q.Enqueue(classify.PacketEnvelope{Flow: flow}, match, now)
		if err != nil || verdict.Reason != Admitted {
			t.Fatalf("enqueue: %+v %v", verdict, err)
		}
		return verdict.ID
	}
	slot := func(class string, id uint64) QueueSlot {
		t.Helper()
		queue := q.classes[class]
		for offset := range queue.ring.count {
			if candidate := queue.ring.at(offset); candidate.ID == id {
				return candidate
			}
		}
		t.Fatalf("slot %d not in %s", id, class)
		return QueueSlot{}
	}
	gen1 := send("a", "f", 1)
	q.EstablishOrder(func(classify.PacketEnvelope) string { return "b" }, 2)
	gen2 := send("b", "f", 2)
	q.EstablishOrder(func(classify.PacketEnvelope) string { return "a" }, 3)
	gen3 := send("a", "f", 3)
	if !slot("b", gen2).Held || !slot("a", gen3).Held {
		t.Fatal("chained handoff did not hold newer stock")
	}
	if head, found := q.Peek("b"); found {
		t.Fatalf("held gen-2 packet became visible: %+v", head)
	}
	if _, err := q.Finish("a", gen1); err != nil {
		t.Fatal(err)
	}
	if slot("b", gen2).Held {
		t.Fatal("gen-2 stock still held after the pre-switch generation drained")
	}
	if !slot("a", gen3).Held {
		t.Fatal("gen-3 stock released before the gen-2 stock drained")
	}
	if head, found := q.Peek("b"); !found || head.ID != gen2 {
		t.Fatalf("gen-2 not dispatchable: %+v %v", head, found)
	}
	if _, err := q.Finish("b", gen2); err != nil {
		t.Fatal(err)
	}
	if slot("a", gen3).Held {
		t.Fatal("gen-3 stock still held after every earlier generation drained")
	}
	if head, found := q.Peek("a"); !found || head.ID != gen3 {
		t.Fatalf("gen-3 not dispatchable: %+v %v", head, found)
	}
	if _, err := q.Finish("a", gen3); err != nil {
		t.Fatal(err)
	}
	if len(q.Handoffs()) != 0 {
		t.Fatalf("stale handoffs: %+v", q.Handoffs())
	}
}
