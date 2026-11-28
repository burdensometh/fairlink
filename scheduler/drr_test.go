package scheduler

import (
	"fmt"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

var options = Options{ControlBurstBytes: 1220, RetryLimit: 2, RetryDelayMS: 5, BatchSize: 16}

func testScheduler(tb testing.TB, classes []Class, root pacer.Spec, start time.Time) (*Scheduler, *queues.Store, *pacer.TokenLedger) {
	tb.Helper()
	groups := make(map[string]pacer.Spec)
	for _, class := range classes {
		groups[class.FlowClass.Group] = pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	}
	return testSchedulerGroups(tb, classes, root, groups, start)
}

func testSchedulerGroups(tb testing.TB, classes []Class, root pacer.Spec, groups map[string]pacer.Spec, start time.Time) (*Scheduler, *queues.Store, *pacer.TokenLedger) {
	tb.Helper()
	budgets := make(map[string]pacer.ClassBudget)
	for _, class := range classes {
		route := class.FlowClass
		budget := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
		budgets[route.Name] = pacer.ClassBudget{Group: route.Group, Spec: budget}
	}
	return buildScheduler(tb, classes, pacer.Topology{Root: root, Groups: groups, Classes: budgets}, start)
}

func buildScheduler(tb testing.TB, classes []Class, topology pacer.Topology, start time.Time) (*Scheduler, *queues.Store, *pacer.TokenLedger) {
	tb.Helper()
	policies := make(map[string]queues.Policy)
	for _, class := range classes {
		route := class.FlowClass
		policies[route.Name] = queues.Policy{Limits: queues.Limits{Packets: 1024, Bytes: 2 << 20}, Overflow: queues.DropTail}
	}
	q, err := queues.New(queues.Limits{Packets: 16384, Bytes: 16 << 20}, policies)
	if err != nil {
		tb.Fatal(err)
	}
	ledger, err := pacer.New(topology, start)
	if err != nil {
		tb.Fatal(err)
	}
	s, err := New(classes, options)
	if err != nil {
		tb.Fatal(err)
	}
	return s, q, ledger
}

func classWith(name string, priority classify.Priority, quantum int) Class {
	return Class{FlowClass: classify.FlowClass{Name: name, Group: "g", Priority: priority}, Quantum: quantum}
}

func queueFrame(tb testing.TB, q *queues.Store, class Class, packet classify.PacketEnvelope, now time.Time) {
	tb.Helper()
	verdict, err := q.Enqueue(packet, classify.Match{Class: class.FlowClass, Generation: 1}, now)
	if err != nil || verdict.Reason != queues.Admitted {
		tb.Fatalf("prepare %s: %+v %v", class.FlowClass.Name, verdict, err)
	}
}

func accept(tb testing.TB, schedule *Scheduler, queue *queues.Store, ledger *pacer.TokenLedger, choice *Selection, now time.Time) {
	tb.Helper()
	route := choice.Slot.Match.Class
	ticket, _, err := ledger.Reserve(route.Group, route.Name, choice.Slot.Packet.Size(), now)
	if err != nil || ticket == nil {
		tb.Fatalf("reserve choice: %v", err)
	}
	if err := ledger.Settle(ticket, true); err != nil {
		tb.Fatal(err)
	}
	if _, err := queue.Finish(route.Name, choice.Slot.ID); err != nil {
		tb.Fatal(err)
	}
	if err := schedule.Settle(choice, true, queue.Pending(route.Name)); err != nil {
		tb.Fatal(err)
	}
}

func TestDRRWeightsAndControlBound(t *testing.T) {
	classes := []Class{
		classWith("bulk", classify.Regular, 100),
		classWith("voice", classify.Regular, 200),
		classWith("signal", classify.Control, 100),
	}
	start := time.Unix(1, 0)
	s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}, start)
	for _, class := range classes {
		for index := range 320 {
			packet := classify.PacketEnvelope{Flow: "pk", Sequence: uint64(index), Body: make([]byte, 82)}
			queueFrame(t, q, class, packet, start)
		}
	}

	totals := make(map[string]int)
	streak := 0
	for range 390 {
		pick, _, err := s.Choose(q, ledger, start)
		if err != nil || pick == nil {
			t.Fatalf("choose saturated queue: %v", err)
		}
		name := pick.Slot.Match.Class.Name
		totals[name]++
		if name == "signal" {
			streak += pick.Slot.Packet.Size()
			if streak > options.ControlBurstBytes {
				t.Fatalf("control exceeded the bound while regular queues were ready: %d", streak)
			}
		} else {
			streak = 0
		}
		accept(t, s, q, ledger, pick, start)
	}
	if totals["bulk"] == 0 || totals["voice"] == 0 || abs(totals["voice"]-2*totals["bulk"]) > 3 {
		t.Fatalf("unexpected weighted shares: %+v", totals)
	}
}

func abs(number int) int { return max(number, -number) }

func TestSharedRootMakesProgressForLargeFrames(t *testing.T) {
	classes := []Class{classWith("large", classify.Regular, 1024), classWith("small", classify.Regular, 1024)}
	start := time.Unix(1, 0)
	s, q, ledger := testScheduler(t, classes, pacer.Spec{BytesPerSecond: 1000, BurstBytes: 1220}, start)
	for _, class := range classes {
		size := 50
		if class.FlowClass.Name == "large" {
			size = 1000
		}
		for seq := range 160 {
			queueFrame(t, q, class, classify.PacketEnvelope{Flow: "f", Sequence: uint64(seq), Body: make([]byte, size-17)}, start)
		}
	}
	clock := start
	large, small := 0, 0
	for range 100 {
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if !round.WakeAt.After(clock) {
				t.Fatalf("stalled: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		if pick.Slot.Match.Class.Name == "large" {
			large++
		} else {
			small++
		}
		accept(t, s, q, ledger, pick, clock)
	}
	if large < 2 || small < 2 {
		t.Fatalf("mixed frames made insufficient progress: large=%d small=%d", large, small)
	}
}

func groupClass(name string, priority classify.Priority, group string, quantum int) Class {
	return Class{FlowClass: classify.FlowClass{Name: name, Group: group, Priority: priority}, Quantum: quantum}
}

func frame(flow string, sequence uint64, size int) classify.PacketEnvelope {
	return classify.PacketEnvelope{Flow: flow, Sequence: sequence, Body: make([]byte, size-classify.HeaderBytes-len(flow))}
}

func heldGroup(s *Scheduler, group, class string) bool {
	for _, held := range s.Snapshot().HeldGroups {
		if held.Group == group && held.Class == class {
			return true
		}
	}
	return false
}

func drive(t *testing.T, s *Scheduler, q *queues.Store, ledger *pacer.TokenLedger, clock time.Time, stop func(name string) bool) (time.Time, string) {
	t.Helper()
	for steps := 0; ; steps++ {
		if steps > 10000 {
			t.Fatal("scheduler made no progress")
		}
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if stop != nil && stop("") {
				return clock, ""
			}
			if !round.WakeAt.After(clock) {
				t.Fatalf("stalled without a wake time: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		name := pick.Slot.Match.Class.Name
		accept(t, s, q, ledger, pick, clock)
		if stop != nil && stop(name) {
			return clock, name
		}
	}
}

// A regular head entitled in its own class bucket must obtain the shared
// group quota in bounded time even when small control frames in the same
// group are continuously replenished and the control burst is spent.
func TestSharedGroupHoldSpansLanes(t *testing.T) {
	classes := []Class{
		classWith("bulk", classify.Regular, 1024),
		classWith("signal", classify.Control, 512),
	}
	start := time.Unix(1, 0)
	groups := map[string]pacer.Spec{"g": {BytesPerSecond: 1000, BurstBytes: 1220}}
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	s, q, ledger := testSchedulerGroups(t, classes, root, groups, start)
	for seq := range 4 {
		queueFrame(t, q, classes[0], frame("bulk", uint64(seq), 1000), start)
	}
	signalSeq := uint64(0)
	replenish := func(now time.Time) {
		queueFrame(t, q, classes[1], frame("signal", signalSeq, 100), now)
		signalSeq++
	}
	replenish(start)

	clock := start
	deadline := start.Add(10 * time.Second)
	bulkSent, signalSent := 0, 0
	for bulkSent < 2 {
		if !clock.Before(deadline) {
			t.Fatalf("regular head starved behind replenished control traffic: bulk=%d signal=%d", bulkSent, signalSent)
		}
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if !round.WakeAt.After(clock) {
				t.Fatalf("stalled without a wake time: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		name := pick.Slot.Match.Class.Name
		accept(t, s, q, ledger, pick, clock)
		if name == "bulk" {
			bulkSent++
		} else {
			signalSent++
			replenish(clock)
		}
		for _, balance := range ledger.Snapshot(clock) {
			if balance.NanoBytes < 0 || balance.NanoBytes > balance.Spec.BurstBytes*pacer.Scale {
				t.Fatalf("bucket %s/%s outside its contract: %+v", balance.Scope, balance.Name, balance)
			}
		}
	}
	if signalSent == 0 {
		t.Fatal("control traffic made no progress")
	}
}

// A group hold must not outlive the owner's readiness: once the waiting
// regular head is held back by a retry, same-group control traffic keeps
// making progress against the shared bucket.
func TestGroupHoldReleasesForRetry(t *testing.T) {
	classes := []Class{
		classWith("bulk", classify.Regular, 1024),
		classWith("signal", classify.Control, 512),
	}
	start := time.Unix(1, 0)
	groups := map[string]pacer.Spec{"g": {BytesPerSecond: 1000, BurstBytes: 1220}}
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	s, q, ledger := testSchedulerGroups(t, classes, root, groups, start)
	queueFrame(t, q, classes[0], frame("bulk", 0, 1000), start)
	for seq := range 64 {
		queueFrame(t, q, classes[1], frame("signal", uint64(seq+1), 100), start)
	}

	clock, _ := drive(t, s, q, ledger, start, func(string) bool { return heldGroup(s, "g", "bulk") })
	head, found := q.Peek("bulk")
	if !found {
		t.Fatal("bulk queue emptied before the retry")
	}
	retryAt := clock.Add(time.Hour)
	if _, err := q.Retry("bulk", head.ID, retryAt); err != nil {
		t.Fatal(err)
	}

	for {
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if !round.WakeAt.After(clock) || !round.WakeAt.Before(retryAt) {
				t.Fatalf("no progress while the regular head waits for its retry: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		if name := pick.Slot.Match.Class.Name; name != "signal" {
			t.Fatalf("retry-blocked regular head blocked eligible traffic: %s sent", name)
		}
		accept(t, s, q, ledger, pick, clock)
		break
	}
	if heldGroup(s, "g", "bulk") {
		t.Fatal("group hold survived the owner's retry")
	}
}

// A group hold is scoped to its group: while a regular head waits on one
// shared group bucket, traffic in unrelated groups keeps sending.
func TestGroupHoldLeavesUnrelatedGroupsAlone(t *testing.T) {
	classes := []Class{
		groupClass("bulk", classify.Regular, "g1", 1024),
		groupClass("signal", classify.Control, "g2", 512),
		groupClass("other", classify.Regular, "g2", 512),
	}
	start := time.Unix(1, 0)
	groups := map[string]pacer.Spec{
		"g1": {BytesPerSecond: 1000, BurstBytes: 1220},
		"g2": {BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20},
	}
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	s, q, ledger := testSchedulerGroups(t, classes, root, groups, start)
	for seq := range 4 {
		queueFrame(t, q, classes[0], frame("bulk", uint64(seq), 1000), start)
	}
	for seq := range 64 {
		queueFrame(t, q, classes[1], frame("signal", uint64(seq), 100), start)
		queueFrame(t, q, classes[2], frame("other", uint64(seq), 100), start)
	}

	clock, first := drive(t, s, q, ledger, start, func(string) bool { return heldGroup(s, "g1", "bulk") })
	if first == "bulk" {
		t.Fatal("bulk sent while its group bucket was short")
	}
	for range 20 {
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if !round.WakeAt.After(clock) {
				t.Fatalf("stalled without a wake time: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		if class := pick.Slot.Match.Class; class.Group != "g2" {
			t.Fatalf("hold on g1 leaked into an unrelated group: %s/%s sent", class.Group, class.Name)
		}
		accept(t, s, q, ledger, pick, clock)
	}
	if !heldGroup(s, "g1", "bulk") {
		t.Fatal("bulk lost its group hold while waiting")
	}
}

// A regular head short of its own class quota places no hold, so control
// traffic in the same group keeps its progress.
func TestControlProgressesWhileRegularClassUnready(t *testing.T) {
	classes := []Class{
		classWith("bulk", classify.Regular, 1024),
		classWith("signal", classify.Control, 512),
	}
	start := time.Unix(1, 0)
	huge := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	topology := pacer.Topology{
		Root:   huge,
		Groups: map[string]pacer.Spec{"g": huge},
		Classes: map[string]pacer.ClassBudget{
			"bulk":   {Group: "g", Spec: pacer.Spec{BytesPerSecond: 100, BurstBytes: 1220}},
			"signal": {Group: "g", Spec: huge},
		},
	}
	s, q, ledger := buildScheduler(t, classes, topology, start)
	for seq := range 4 {
		queueFrame(t, q, classes[0], frame("bulk", uint64(seq), 1000), start)
	}
	for seq := range 64 {
		queueFrame(t, q, classes[1], frame("signal", uint64(seq), 100), start)
	}

	clock, first := drive(t, s, q, ledger, start, func(name string) bool { return name == "bulk" })
	if first != "bulk" {
		t.Fatalf("bulk never sent: %s", first)
	}
	for range 20 {
		pick, round, err := s.Choose(q, ledger, clock)
		if err != nil {
			t.Fatal(err)
		}
		if pick == nil {
			if !round.WakeAt.After(clock) {
				t.Fatalf("stalled without a wake time: %+v", round)
			}
			clock = round.WakeAt
			continue
		}
		if name := pick.Slot.Match.Class.Name; name != "signal" {
			t.Fatalf("class-blocked regular head blocked eligible traffic: %s sent", name)
		}
		accept(t, s, q, ledger, pick, clock)
	}
}

func BenchmarkDRRManyClasses(b *testing.B) {
	for _, count := range []int{16, 64, 256} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			classes := make([]Class, count)
			for index := range classes {
				classes[index] = classWith(fmt.Sprintf("class-%03d", index), classify.Regular, 128)
			}
			start := time.Unix(1, 0)
			s, q, ledger := testScheduler(b, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
			packet := classify.PacketEnvelope{Flow: "f"}
			byName := make(map[string]Class, len(classes))
			for _, class := range classes {
				queueFrame(b, q, class, packet, start)
				byName[class.FlowClass.Name] = class
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := range b.N {
				now := start.Add(time.Duration(index) * time.Microsecond)
				pick, _, err := s.Choose(q, ledger, now)
				if err != nil || pick == nil {
					b.Fatalf("choose: %v", err)
				}
				accept(b, s, q, ledger, pick, now)
				queueFrame(b, q, byName[pick.Slot.Match.Class.Name], packet, now)
			}
		})
	}
}

func BenchmarkDRRIdleScan(b *testing.B) {
	classes := make([]Class, 256)
	for index := range classes {
		classes[index] = classWith(fmt.Sprintf("class-%03d", index), classify.Regular, 128)
	}
	start := time.Unix(1, 0)
	s, q, ledger := testScheduler(b, classes, pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}, start)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		pick, round, err := s.Choose(q, ledger, start)
		if err != nil || pick != nil || round.Empty != len(classes) {
			b.Fatalf("idle scan: %+v %v", round, err)
		}
	}
}
