package control_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

// sliceSource adapts eager in-memory packets to control.FrameSource; it is
// the reference the file-backed source is checked against.
type sliceSource []classify.PacketEnvelope

func (s sliceSource) Len() int { return len(s) }

func (s sliceSource) At(index int) (classify.PacketEnvelope, error) {
	return s[index], nil
}

func replayConfig(t *testing.T) control.Config {
	t.Helper()
	config := baseline(t)
	config.GlobalQueue = queues.Limits{Packets: queues.MaxPackets, Bytes: queues.MaxBytes}
	for i := range config.Classes {
		config.Classes[i].Queue.Limits = queues.Limits{Packets: queues.MaxPackets, Bytes: queues.MaxBytes}
	}
	return config
}

func writeReplayFixture(t *testing.T, plan link.TrafficPlan) (string, []classify.PacketEnvelope) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "frames.hex")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := link.NewFixtureWriter(file)
	if _, err := link.Generate(context.Background(), plan, writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	reference, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
	packets, err := link.ReadFixture(reference)
	if err != nil {
		t.Fatal(err)
	}
	return path, packets
}

func wireBytes(t *testing.T, packets []classify.PacketEnvelope) [][]byte {
	t.Helper()
	var wires [][]byte
	for _, packet := range packets {
		wire, err := link.Encode(packet, nil)
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, wire)
	}
	return wires
}

func TestReplayFileSourceMatchesEagerReference(t *testing.T) {
	path, packets := writeReplayFixture(t, link.TrafficPlan{Version: 1, Seed: 21, Streams: []link.StreamPlan{
		{Flow: "alpha", FirstSequence: 100, Count: 240, PayloadBytes: classify.MaxBodyBytes},
		{Flow: "bravo", FirstSequence: 7, Count: 200, Mark: 13, PayloadBytes: 300},
		{Flow: "charlie", FirstSequence: 55, Count: 160, Mark: 63, PayloadBytes: 0},
	}})
	scenario := control.Scenario{
		Version: control.ScenarioVersion,
		Start:   time.Unix(1_700_000_000, 0).UTC(),
		Actions: []control.Action{
			{Kind: control.ActionAdmit, First: 400, Count: 12},
			{Kind: control.ActionAdmit, First: 7, Count: 5},
			{Kind: control.ActionAdmit, First: 400, Count: 4},
			{Kind: control.ActionPump, Budget: 3},
			{Kind: control.ActionAdvance, Millis: 250},
			{Kind: control.ActionDrain, Budget: 500, Millis: 120000},
		},
	}
	run := func(frames control.FrameSource) (control.ReplayReport, []classify.PacketEnvelope) {
		clock := pacer.NewManualClock(scenario.Start)
		var sent []classify.PacketEnvelope
		sender := link.SendFunc(func(_ context.Context, packet classify.PacketEnvelope) link.LinkFeedback {
			sent = append(sent, packet.Clone())
			return link.LinkFeedback{Status: link.Accepted, Bytes: packet.Size()}
		})
		engine, err := control.NewEngine(replayConfig(t), clock, sender, control.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		report, err := control.Replay(context.Background(), engine, clock, scenario, frames, nil)
		if err != nil {
			t.Fatal(err)
		}
		return report, sent
	}
	referenceReport, referenceSent := run(sliceSource(packets))

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	index, err := link.IndexFixture(file)
	if err != nil {
		t.Fatal(err)
	}
	indexedReport, indexedSent := run(index.Source(file))

	if !reflect.DeepEqual(indexedReport, referenceReport) {
		t.Fatal("file-backed replay report diverged from the eager reference")
	}
	// The received sequence must follow action order exactly, including the
	// out-of-order segment and the repeated reference, byte for byte.
	var want []classify.PacketEnvelope
	for _, span := range [][2]int{{400, 12}, {7, 5}, {400, 4}} {
		want = append(want, packets[span[0]:span[0]+span[1]]...)
	}
	if !reflect.DeepEqual(wireBytes(t, referenceSent), wireBytes(t, want)) {
		t.Fatal("received wire bytes do not match scenario action order")
	}
	if !reflect.DeepEqual(wireBytes(t, indexedSent), wireBytes(t, referenceSent)) {
		t.Fatal("file-backed replay sent different wire bytes than the eager reference")
	}
}

func allocDelta(f func()) uint64 {
	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestReplayAllocationsTrackWindowNotPayload(t *testing.T) {
	plan := func(frames int) link.TrafficPlan {
		return link.TrafficPlan{Version: 1, Seed: 33, Streams: []link.StreamPlan{
			{Flow: "alpha", FirstSequence: 1, Count: frames, PayloadBytes: classify.MaxBodyBytes},
		}}
	}
	smallPath, _ := writeReplayFixture(t, plan(2_000))
	largePath, _ := writeReplayFixture(t, plan(20_000))
	scenario := control.Scenario{
		Version: control.ScenarioVersion,
		Start:   time.Unix(1_700_000_000, 0).UTC(),
		Actions: []control.Action{
			{Kind: control.ActionAdmit, First: 1000, Count: 8},
			{Kind: control.ActionAdmit, First: 3, Count: 2},
			{Kind: control.ActionDrain, Budget: 100, Millis: 120000},
		},
	}
	replay := func(frames control.FrameSource) {
		clock := pacer.NewManualClock(scenario.Start)
		engine, err := control.NewEngine(replayConfig(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := control.Replay(context.Background(), engine, clock, scenario, frames, nil); err != nil {
			t.Fatal(err)
		}
	}
	indexed := func(path string) uint64 {
		return allocDelta(func() {
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			index, err := link.IndexFixture(file)
			if err != nil {
				t.Fatal(err)
			}
			replay(index.Source(file))
		})
	}
	eager := func(path string) uint64 {
		return allocDelta(func() {
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			packets, err := link.ReadFixture(file)
			if err != nil {
				t.Fatal(err)
			}
			replay(sliceSource(packets))
		})
	}
	indexedSmall, indexedLarge := indexed(smallPath), indexed(largePath)
	eagerSmall, eagerLarge := eager(smallPath), eager(largePath)
	t.Logf("total allocations: indexed %d → %d bytes, eager %d → %d bytes",
		indexedSmall, indexedLarge, eagerSmall, eagerLarge)
	if indexedLarge-indexedSmall > 4<<20 {
		t.Fatalf("indexed replay allocations grew with the payload: %d → %d", indexedSmall, indexedLarge)
	}
	if eagerLarge-eagerSmall < 8<<20 {
		t.Fatalf("eager reference did not grow with the payload: %d → %d", eagerSmall, eagerLarge)
	}
}
