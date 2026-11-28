package link

import (
	"bytes"
	"context"
	"encoding/hex"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"fairlink/classify"
)

func encodeRecord(t *testing.T, packet classify.PacketEnvelope) string {
	t.Helper()
	frame, err := Encode(packet, nil)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(frame)
}

func generateFixture(t *testing.T, plan TrafficPlan) string {
	t.Helper()
	var raw bytes.Buffer
	writer := NewFixtureWriter(&raw)
	if _, err := Generate(context.Background(), plan, writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return raw.String()
}

func TestIndexFixtureRandomAccessMatchesReadFixture(t *testing.T) {
	generated := generateFixture(t, TrafficPlan{Version: 1, Seed: 99, Streams: []StreamPlan{
		{Flow: "alpha", FirstSequence: 3, Count: 40, PayloadBytes: 0},
		{Flow: "bravo", FirstSequence: 9, Count: 35, Mark: 63, PayloadBytes: 137},
		{Flow: "charlie", FirstSequence: 1, Count: 25, Mark: 7, PayloadBytes: classify.MaxBodyBytes},
	}})
	// Interleave comments and blank lines, indent one record, and leave the
	// final record unterminated.
	lines := strings.Split(strings.TrimSuffix(generated, "\n"), "\n")
	var raw strings.Builder
	raw.WriteString(lines[0] + "\n# comment before data\n\n")
	for i, line := range lines[1:] {
		if i == 10 {
			raw.WriteString("   \n# another comment\n")
		}
		if i == 20 {
			raw.WriteString("  " + line + "\n")
			continue
		}
		if i == 40 {
			raw.WriteString(line + "  \t\n")
			continue
		}
		raw.WriteString(line + "\n")
	}
	fixture := strings.TrimSuffix(raw.String(), "\n")

	packets, err := ReadFixture(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	index, err := IndexFixture(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if index.Len() != len(packets) || len(packets) != 100 {
		t.Fatalf("index holds %d records, reference holds %d", index.Len(), len(packets))
	}
	source := index.Source(bytes.NewReader([]byte(fixture)))
	if source.Len() != len(packets) {
		t.Fatalf("source holds %d records", source.Len())
	}
	// Out-of-order and repeated reads must return identical packets.
	for i := 0; i < 2*len(packets); i++ {
		position := (i * 37) % len(packets)
		got, err := source.At(position)
		if err != nil {
			t.Fatalf("at %d: %v", position, err)
		}
		if !reflect.DeepEqual(got, packets[position]) {
			t.Fatalf("frame %d diverged from the eager reference", position)
		}
	}
	if _, err := source.At(-1); err == nil {
		t.Fatal("negative index accepted")
	}
	if _, err := source.At(len(packets)); err == nil {
		t.Fatal("out-of-range index accepted")
	}
}

func TestIndexFixtureValidatesLikeReadFixture(t *testing.T) {
	valid := encodeRecord(t, classify.PacketEnvelope{Flow: "alpha", Sequence: 1, Body: []byte{1, 2, 3}})
	cases := map[string]string{
		"empty":          "",
		"bad header":     "fairlink-frames-v2\n" + valid + "\n",
		"bad hex":        fixtureHeader + "\n" + valid + "\nzz\n",
		"odd hex":        fixtureHeader + "\nabc\n",
		"bad frame":      fixtureHeader + "\n" + valid + "\n00112233\n",
		"corrupt tail":   fixtureHeader + "\n" + valid + "\n# kept\nnot-hex\n",
		"overlong line":  fixtureHeader + "\n" + strings.Repeat("61", maxRecordLine) + "\n",
		"header only":    fixtureHeader + "\n# nothing else\n",
		"crlf endings":   fixtureHeader + "\r\n" + valid + "\r\n",
		"padded records": fixtureHeader + "\n  " + valid + "  \n\t" + valid + "\n",
	}
	for name, fixture := range cases {
		_, referenceErr := ReadFixture(strings.NewReader(fixture))
		_, indexErr := IndexFixture(strings.NewReader(fixture))
		if (referenceErr == nil) != (indexErr == nil) {
			t.Fatalf("%s: read %v, index %v", name, referenceErr, indexErr)
		}
		if referenceErr != nil && referenceErr.Error() != indexErr.Error() {
			t.Fatalf("%s: read %q, index %q", name, referenceErr, indexErr)
		}
	}
}

func TestIndexFixtureEnforcesFrameCap(t *testing.T) {
	record := encodeRecord(t, classify.PacketEnvelope{Flow: "a", Sequence: 1})
	var raw strings.Builder
	raw.WriteString(fixtureHeader + "\n")
	for i := 0; i < MaxFixtureFrames+1; i++ {
		raw.WriteString(record + "\n")
	}
	fixture := raw.String()
	_, referenceErr := ReadFixture(strings.NewReader(fixture))
	_, indexErr := IndexFixture(strings.NewReader(fixture))
	if referenceErr == nil || indexErr == nil || referenceErr.Error() != indexErr.Error() {
		t.Fatalf("frame cap: read %v, index %v", referenceErr, indexErr)
	}
}

var memorySink any

func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

func retainedByReadFixture(raw string) int64 {
	base := heapAlloc()
	packets, err := ReadFixture(strings.NewReader(raw))
	if err != nil {
		panic(err)
	}
	retained := int64(heapAlloc()) - int64(base)
	memorySink = packets
	runtime.KeepAlive(raw) // keep the input out of the delta
	return retained
}

func retainedByIndexFixture(raw string) int64 {
	base := heapAlloc()
	index, err := IndexFixture(strings.NewReader(raw))
	if err != nil {
		panic(err)
	}
	retained := int64(heapAlloc()) - int64(base)
	memorySink = index
	runtime.KeepAlive(raw) // keep the input out of the delta
	return retained
}

func TestFixtureIndexRetainsPositionsNotPayloads(t *testing.T) {
	defer func() { memorySink = nil }()
	plan := func(frames int) TrafficPlan {
		return TrafficPlan{Version: 1, Seed: 5, Streams: []StreamPlan{
			{Flow: "alpha", FirstSequence: 1, Count: frames, PayloadBytes: classify.MaxBodyBytes},
		}}
	}
	small, large := generateFixture(t, plan(2_000)), generateFixture(t, plan(20_000))
	eagerSmall, eagerLarge := retainedByReadFixture(small), retainedByReadFixture(large)
	indexSmall, indexLarge := retainedByIndexFixture(small), retainedByIndexFixture(large)
	t.Logf("retained after GC: eager %d → %d bytes, index %d → %d bytes",
		eagerSmall, eagerLarge, indexSmall, indexLarge)
	if eagerLarge-eagerSmall < 15<<20 {
		t.Fatalf("eager reference did not grow with the payload: %d → %d", eagerSmall, eagerLarge)
	}
	if indexLarge > 2<<20 || indexLarge-indexSmall > 2<<20 {
		t.Fatalf("index grew with the payload instead of the record count: %d → %d", indexSmall, indexLarge)
	}
}
