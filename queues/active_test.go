package queues

import (
	"testing"
	"time"

	"fairlink/classify"
)

// activeSet reconstructs the store's internal active set and checks it against
// the real queue depths. Any mismatch would mean the scheduler could miss a
// non-empty queue (no wake-up) or keep probing one that is empty.
func activeSet(t *testing.T, s *Store) map[string]bool {
	t.Helper()
	got := make(map[string]bool)
	for _, name := range s.active {
		if got[name] {
			t.Fatalf("duplicate active entry %q", name)
		}
		got[name] = true
		if i, ok := s.activeIndex[name]; !ok || s.active[i] != name {
			t.Fatalf("activeIndex inconsistent for %q", name)
		}
	}
	if len(s.activeIndex) != len(got) {
		t.Fatalf("activeIndex has %d entries, active has %d", len(s.activeIndex), len(got))
	}
	for name, queue := range s.classes {
		nonEmpty := queue.ring.count != 0
		if got[name] != nonEmpty {
			t.Fatalf("class %q active=%v but depth=%d", name, got[name], queue.ring.count)
		}
	}
	return got
}

// drainActivity consumes the transition log and applies it to a fresh mirror,
// asserting it reproduces the current active set. This is exactly what the
// scheduler does each Choose.
func drainActivity(t *testing.T, s *Store, mirror map[string]bool) {
	t.Helper()
	changes, reset := s.Activity()
	if reset {
		clear(mirror)
		for _, name := range s.ActiveInto(nil) {
			mirror[name] = true
		}
	} else {
		for _, change := range changes {
			if change.Active {
				mirror[change.Class] = true
			} else {
				delete(mirror, change.Class)
			}
		}
	}
	truth := activeSet(t, s)
	if len(mirror) != len(truth) {
		t.Fatalf("mirror size %d != active set size %d (mirror=%v truth=%v)", len(mirror), len(truth), mirror, truth)
	}
	for name := range truth {
		if !mirror[name] {
			t.Fatalf("mirror missing active class %q", name)
		}
	}
}

func TestActiveSetTracksEnqueueEvictRetryReload(t *testing.T) {
	policy := func(overflow Overflow) Policy {
		return Policy{Limits: Limits{Packets: 2, Bytes: 400}, Overflow: overflow}
	}
	policies := map[string]Policy{
		"head": policy(DropHead),
		"tail": policy(DropTail),
		"back": policy(Backpressure),
	}
	global := Limits{Packets: 6, Bytes: 1200}
	s, err := New(global, policies)
	if err != nil {
		t.Fatal(err)
	}
	mirror := make(map[string]bool)
	drainActivity(t, s, mirror) // consume the empty init state

	match := func(name string) classify.Match {
		return classify.Match{Class: classify.FlowClass{Name: name}, Generation: 1}
	}
	enqueue := func(name string, seq uint64, body int) Verdict {
		t.Helper()
		packet := classify.PacketEnvelope{Flow: "f", Sequence: seq, Body: make([]byte, body)}
		verdict, err := s.Enqueue(packet, match(name), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		drainActivity(t, s, mirror)
		return verdict
	}

	// Enqueue across classes: each first packet marks the class active.
	first := enqueue("head", 1, 10)
	enqueue("tail", 1, 10)
	enqueue("back", 1, 10)
	// Retry the head of "head": it stays active and keeps the same head.
	if _, err := s.Retry("head", first.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	drainActivity(t, s, mirror)
	// DropHead eviction: fill "head" to its 2-packet limit, then add one more.
	// The head is evicted but the class stays active because the new packet
	// takes its place; the transition must never leave the class inactive.
	enqueue("head", 2, 10) // fills to 2 packets
	verdict := enqueue("head", 3, 10)
	if len(verdict.Evicted) != 1 {
		t.Fatalf("expected one eviction, got %+v", verdict)
	}
	// Drain "tail" completely via Finish: it becomes inactive.
	tailHead, _ := s.Peek("tail")
	if _, err := s.Finish("tail", tailHead.ID); err != nil {
		t.Fatal(err)
	}
	drainActivity(t, s, mirror)
	if mirror["tail"] {
		t.Fatal("tail should be inactive after draining")
	}
	// A drop-tail rejection (queue full) must not change activity.
	enqueue("tail", 1, 10)
	enqueue("tail", 2, 10)
	before := len(mirror)
	if verdict := enqueue("tail", 3, 10); verdict.Reason != ClassLimit && verdict.Reason != GlobalLimit {
		t.Fatalf("expected a drop-tail rejection, got %+v", verdict)
	}
	if len(mirror) != before {
		t.Fatalf("rejected enqueue changed activity: %d -> %d", before, len(mirror))
	}

	// Reload that removes an empty class and adds a new one: the active set
	// must drop the removed name and the new class starts inactive.
	next := map[string]Policy{
		"head": policy(DropHead),
		"back": policy(Backpressure),
		"new":  policy(DropTail),
	}
	// Drain "tail" first so removal is permitted.
	for {
		if head, ok := s.Peek("tail"); ok {
			if _, err := s.Finish("tail", head.ID); err != nil {
				t.Fatal(err)
			}
			continue
		}
		break
	}
	drainActivity(t, s, mirror)
	if err := s.Reconfigure(global, next); err != nil {
		t.Fatal(err)
	}
	drainActivity(t, s, mirror)
	if mirror["tail"] || mirror["new"] {
		t.Fatalf("reload left stale activity: %v", mirror)
	}
	// Newly admitted "new" class must appear.
	enqueue("new", 1, 10)
	if !mirror["new"] {
		t.Fatal("new class did not become active")
	}
}

// TestActiveSetAfterLogReset forces the transition log past its overflow
// threshold so the next Activity call reports reset and the reader rebuilds
// from the active set; the mirror must still match exactly.
func TestActiveSetAfterLogReset(t *testing.T) {
	policies := map[string]Policy{
		"a": {Limits: Limits{Packets: 100, Bytes: 10000}, Overflow: DropTail},
		"b": {Limits: Limits{Packets: 100, Bytes: 10000}, Overflow: DropTail},
	}
	s, err := New(Limits{Packets: 1000, Bytes: 20000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	mirror := make(map[string]bool)
	drainActivity(t, s, mirror)
	// The threshold is 4*len(classes)+64; cycle empty/full far past it
	// without draining, so changes accumulate and eventually force a reset.
	matchA := classify.Match{Class: classify.FlowClass{Name: "a"}, Generation: 1}
	for i := 0; i < 500; i++ {
		packet := classify.PacketEnvelope{Flow: "f", Sequence: uint64(i), Body: make([]byte, 4)}
		if _, err := s.Enqueue(packet, matchA, time.Now()); err != nil {
			t.Fatal(err)
		}
		head, _ := s.Peek("a")
		if _, err := s.Finish("a", head.ID); err != nil {
			t.Fatal(err)
		}
	}
	drainActivity(t, s, mirror)
	if len(mirror) != 0 {
		t.Fatalf("mirror should be empty after full drain, got %v", mirror)
	}
	// One more enqueue must be reflected.
	packet := classify.PacketEnvelope{Flow: "f", Sequence: 999, Body: make([]byte, 4)}
	if _, err := s.Enqueue(packet, matchA, time.Now()); err != nil {
		t.Fatal(err)
	}
	drainActivity(t, s, mirror)
	if !mirror["a"] {
		t.Fatal("enqueue after reset lost activity")
	}
}
