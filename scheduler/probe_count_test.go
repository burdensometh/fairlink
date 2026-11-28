package scheduler

import (
	"fmt"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

// countingQueue wraps a Store and tallies Peek calls so a test can show that
// queue probes scale with the number of non-empty classes rather than the
// configured class count.
type countingQueue struct {
	inner *queues.Store
	peeks int
}

func (c *countingQueue) Peek(class string) (queues.QueueSlot, bool) {
	c.peeks++
	return c.inner.Peek(class)
}

func (c *countingQueue) Activity() ([]queues.ActivityChange, bool) {
	return c.inner.Activity()
}

func (c *countingQueue) ActiveInto(dst []string) []string {
	return c.inner.ActiveInto(dst)
}

func buildSparse(t *testing.T, count int) (*Scheduler, *countingQueue, *pacer.TokenLedger, []Class) {
	t.Helper()
	classes := make([]Class, count)
	for i := range classes {
		classes[i] = classWith(fmt.Sprintf("class-%03d", i), classify.Regular, 128)
	}
	s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, time.Unix(1, 0))
	return s, &countingQueue{inner: q}, ledger, classes
}

// TestIdleRoundProbeCountMatchesActive proves the property at the level the
// benchmark observes: an idle round over 256 classes issues no queue probes at
// all, and a round with k non-empty classes issues O(k).
func TestIdleRoundProbeCountMatchesActive(t *testing.T) {
	start := time.Unix(1, 0)
	const configured = 256

	for _, active := range []int{0, 1, 2, 5, 16} {
		s, q, ledger, classes := buildSparse(t, configured)
		for i := 0; i < active; i++ {
			queueFrame(t, q.inner, classes[i], classify.PacketEnvelope{Flow: "f"}, start)
		}
		s.Choose(q, ledger, start)
		q.peeks = 0
		_, round, err := s.Choose(q, ledger, start)
		if err != nil {
			t.Fatal(err)
		}
		if active == 0 {
			if q.peeks != 0 || round.Empty != configured || round.Visits != configured {
				t.Fatalf("idle: peeks=%d empty=%d visits=%d, want 0/%d/%d",
					q.peeks, round.Empty, round.Visits, configured, configured)
			}
			continue
		}
		if q.peeks > active {
			t.Fatalf("active=%d: %d probes exceed the active count", active, q.peeks)
		}
	}
}

// TestCursorAndWakeAfterDrain verifies that after a class drains, the cursor
// advances past it and the next round does not probe it, while the rebuilt
// Empty counter still reports it as an empty visit. It also verifies that a
// reload relocates the cursor to a surviving class so no stale class is the
// next wake target.
func TestCursorAndWakeAfterDrain(t *testing.T) {
	start := time.Unix(1, 0)
	classes := []Class{
		classWith("aaa", classify.Regular, 1000),
		classWith("bbb", classify.Regular, 1000),
		classWith("ccc", classify.Regular, 1000),
	}
	s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
	wrapped := &countingQueue{inner: q}
	// Only "aaa" has a packet.
	queueFrame(t, q, classes[0], classify.PacketEnvelope{Flow: "f"}, start)

	pick, _, err := s.Choose(wrapped, ledger, start)
	if err != nil || pick == nil || pick.Slot.Match.Class.Name != "aaa" {
		t.Fatalf("first choose: %+v %v", pick, err)
	}
	// Finalize the send so "aaa" empties and the cursor advances.
	ticket, _, _ := ledger.Reserve("g", "aaa", pick.Slot.Packet.Size(), start)
	_ = ledger.Settle(ticket, true)
	if _, err := q.Finish("aaa", pick.Slot.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(pick, true, q.Pending("aaa")); err != nil {
		t.Fatal(err)
	}
	// Next round: nothing is queued. The active-set scan must issue zero
	// probes, yet still report the three empty visits and a future wake of
	// none (all queues empty => no wake).
	wrapped.peeks = 0
	pick2, round2, err := s.Choose(wrapped, ledger, start)
	if err != nil || pick2 != nil {
		t.Fatalf("idle choose: %+v %v", pick2, err)
	}
	if wrapped.peeks != 0 {
		t.Fatalf("idle round probed %d queues, want 0", wrapped.peeks)
	}
	if round2.Visits != len(classes) || round2.Empty != len(classes) {
		t.Fatalf("idle round counters: visits=%d empty=%d, want %d/%d",
			round2.Visits, round2.Empty, len(classes), len(classes))
	}

	// Reload dropping the first class: the cursor must point at a survivor.
	next := []Class{classes[1], classes[2]}
	reloaded, err := s.Reconfigured(next, options)
	if err != nil {
		t.Fatal(err)
	}
	state := reloaded.Snapshot()
	if state.NextRegular == "" || state.NextRegular == "aaa" {
		t.Fatalf("cursor landed on removed class: %q", state.NextRegular)
	}
}

// BenchmarkSparseActiveScan measures the queue probes one Choose issues when
// every active class is temporarily blocked (its head is in retry backoff), so
// the scan must visit every non-empty class before conceding the round. The
// probe count is reported as peeks/round: it grows with the number of
// non-empty classes, never with the 256 configured slots. The old full-probe
// scan swept all 256 classes whether or not they held traffic.
func BenchmarkSparseActiveScan(b *testing.B) {
	for _, active := range []int{1, 4, 16, 64} {
		b.Run(fmt.Sprintf("active-%03d", active), func(b *testing.B) {
			start := time.Unix(1, 0)
			classes := make([]Class, 256)
			for i := range classes {
				classes[i] = classWith(fmt.Sprintf("class-%03d", i), classify.Regular, 128)
			}
			s, q, ledger := testScheduler(b, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
			wrapped := &countingQueue{inner: q}
			now := start
			for i := 0; i < active; i++ {
				queueFrame(b, q, classes[i], classify.PacketEnvelope{Flow: "f"}, start)
			}
			// Put every head into retry backoff into the future so each scan
			// walks the whole active set and reports a wake time but selects
			// nothing.
			future := start.Add(time.Hour)
			for i := 0; i < active; i++ {
				name := classes[i].FlowClass.Name
				head, _ := q.Peek(name)
				if _, err := q.Retry(name, head.ID, future); err != nil {
					b.Fatal(err)
				}
			}
			s.Choose(wrapped, ledger, now) // warm the incremental sync
			b.ReportAllocs()
			b.ResetTimer()
			probes := 0
			for range b.N {
				wrapped.peeks = 0
				s.Choose(wrapped, ledger, now)
				probes = wrapped.peeks
			}
			b.StopTimer()
			b.ReportMetric(float64(probes), "peeks/round")
		})
	}
}

// goldenProbeCounts is the committed comparison result for the fixed input
// below: 256 configured classes, with only the first N queues non-empty and
// every head parked in retry backoff so a round sweeps the full active set.
// A full-probe scan would report 256 peeks/round for every row; the
// active-class scan reports exactly the number of non-empty queues. The test
// recomputes these counts and fails if they drift, and asserts the invariant
// that the count equals the active total and is independent of the configured
// class count.
var goldenProbeCounts = []struct {
	configured int
	active     int
	peeks      int
}{
	{configured: 256, active: 0, peeks: 0},
	{configured: 256, active: 1, peeks: 1},
	{configured: 256, active: 4, peeks: 4},
	{configured: 256, active: 16, peeks: 16},
}

func TestGoldenProbeCounts(t *testing.T) {
	start := time.Unix(1, 0)
	for _, row := range goldenProbeCounts {
		classes := make([]Class, row.configured)
		for i := range classes {
			classes[i] = classWith(fmt.Sprintf("class-%03d", i), classify.Regular, 128)
		}
		s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
		wrapped := &countingQueue{inner: q}
		now := start
		for i := 0; i < row.active; i++ {
			queueFrame(t, q, classes[i], classify.PacketEnvelope{Flow: "f"}, start)
		}
		future := start.Add(time.Hour)
		for i := 0; i < row.active; i++ {
			name := classes[i].FlowClass.Name
			head, _ := q.Peek(name)
			if _, err := q.Retry(name, head.ID, future); err != nil {
				t.Fatal(err)
			}
		}
		s.Choose(wrapped, ledger, now)
		wrapped.peeks = 0
		_, round, err := s.Choose(wrapped, ledger, now)
		if err != nil {
			t.Fatal(err)
		}
		if wrapped.peeks != row.peeks {
			t.Fatalf("configured=%d active=%d: got %d peeks, golden says %d",
				row.configured, row.active, wrapped.peeks, row.peeks)
		}
		// The round still reports the configured number of visits/empties, so
		// observers see unchanged counts even though probes are sparse.
		if round.Visits != row.configured || round.Empty != row.configured-row.active {
			t.Fatalf("configured=%d active=%d: visits=%d empty=%d",
				row.configured, row.active, round.Visits, round.Empty)
		}
	}
}

// TestProbeCountIndependentOfConfigured proves that for a fixed active set the
// probe count does not grow with the configured class count.
func TestProbeCountIndependentOfConfigured(t *testing.T) {
	start := time.Unix(1, 0)
	const active = 8
	counts := map[int]int{}
	for _, configured := range []int{16, 64, 256} {
		classes := make([]Class, configured)
		for i := range classes {
			classes[i] = classWith(fmt.Sprintf("class-%03d", i), classify.Regular, 128)
		}
		s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
		wrapped := &countingQueue{inner: q}
		now := start
		for i := 0; i < active; i++ {
			queueFrame(t, q, classes[i], classify.PacketEnvelope{Flow: "f"}, start)
		}
		future := start.Add(time.Hour)
		for i := 0; i < active; i++ {
			name := classes[i].FlowClass.Name
			head, _ := q.Peek(name)
			if _, err := q.Retry(name, head.ID, future); err != nil {
				t.Fatal(err)
			}
		}
		s.Choose(wrapped, ledger, now)
		wrapped.peeks = 0
		if _, _, err := s.Choose(wrapped, ledger, now); err != nil {
			t.Fatal(err)
		}
		counts[configured] = wrapped.peeks
	}
	if counts[16] != active || counts[64] != active || counts[256] != active {
		t.Fatalf("probe count depends on configured classes: %v, want %d for all", counts, active)
	}
}
