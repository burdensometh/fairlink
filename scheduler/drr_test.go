package scheduler

import (
	"fmt"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

var options = Options{ControlBurstBytes: link.MaxWireBytes, RetryLimit: 2, RetryDelayMS: 5, BatchSize: 16}

func testScheduler(tb testing.TB, classes []Class, root pacer.Spec, start time.Time) (*Scheduler, *queues.Store, *pacer.TokenLedger) {
	tb.Helper()
	policies := make(map[string]queues.Policy)
	budgets := make(map[string]pacer.ClassBudget)
	groups := make(map[string]pacer.Spec)
	for _, class := range classes {
		route := class.FlowClass
		policies[route.Name] = queues.Policy{Limits: queues.Limits{Packets: 1024, Bytes: 2 << 20}, Overflow: queues.DropTail}
		budget := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
		budgets[route.Name] = pacer.ClassBudget{Group: route.Group, Spec: budget}
		groups[route.Group] = budget
	}
	q, err := queues.New(queues.Limits{Packets: 16384, Bytes: 16 << 20}, policies)
	if err != nil {
		tb.Fatal(err)
	}
	ledger, err := pacer.New(pacer.Topology{Root: root, Groups: groups, Classes: budgets}, start)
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

func v1Frame(tb testing.TB, packet classify.PacketEnvelope) link.Frame {
	tb.Helper()
	frame, err := link.V1Frame(packet)
	if err != nil {
		tb.Fatal(err)
	}
	return frame
}

func queueFrame(tb testing.TB, q *queues.Store, class Class, packet classify.PacketEnvelope, now time.Time) {
	tb.Helper()
	verdict, err := q.Enqueue(v1Frame(tb, packet), classify.Match{Class: class.FlowClass, Generation: 1}, now)
	if err != nil || verdict.Reason != queues.Admitted {
		tb.Fatalf("prepare %s: %+v %v", class.FlowClass.Name, verdict, err)
	}
}

func accept(tb testing.TB, schedule *Scheduler, queue *queues.Store, ledger *pacer.TokenLedger, choice *Selection, now time.Time) {
	tb.Helper()
	route := choice.Slot.Match.Class
	ticket, _, err := ledger.Reserve(route.Group, route.Name, choice.Slot.Frame.Size(), now)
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
			streak += pick.Slot.Frame.Size()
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
