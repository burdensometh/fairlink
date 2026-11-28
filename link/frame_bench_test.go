package link

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"fairlink/classify"
)

func BenchmarkShortDatagramCodec(b *testing.B) {
	packet := classify.PacketEnvelope{Flow: "voice", Sequence: 76, Mark: 10, Body: make([]byte, 32)}
	var frame [classify.MaxPacketBytes]byte
	b.SetBytes(int64(packet.Size()))
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		packet.Sequence = uint64(i)
		wire, err := Encode(packet, frame[:0])
		if err != nil {
			b.Fatal(err)
		}
		decoded, err := Decode(wire)
		if err != nil || packet.Sequence != decoded.Sequence {
			b.Fatalf("codec: %v", err)
		}
	}
}

// BenchmarkFixtureReplayWindow contrasts loading a full 100,000-frame
// long-record fixture with indexing it and re-reading only the records a
// scenario selects. Allocations should track the selected window, not the
// fixture payload.
func BenchmarkFixtureReplayWindow(b *testing.B) {
	path := filepath.Join(b.TempDir(), "window.hex")
	file, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	writer := NewFixtureWriter(file)
	_, err = Generate(context.Background(), TrafficPlan{Version: 1, Seed: 11, Streams: []StreamPlan{
		{Flow: "window-alpha", FirstSequence: 1, Count: 50_000, PayloadBytes: classify.MaxBodyBytes},
		{Flow: "window-bravo", FirstSequence: 1, Count: 50_000, Mark: 9, PayloadBytes: classify.MaxBodyBytes},
	}}, writer)
	if err != nil {
		b.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		b.Fatal(err)
	}
	if err := file.Close(); err != nil {
		b.Fatal(err)
	}

	b.Run("eager", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			file, err := os.Open(path)
			if err != nil {
				b.Fatal(err)
			}
			packets, err := ReadFixture(file)
			if err != nil {
				b.Fatal(err)
			}
			if err := file.Close(); err != nil {
				b.Fatal(err)
			}
			if len(packets) != MaxFixtureFrames {
				b.Fatalf("frames: %d", len(packets))
			}
		}
	})
	for _, window := range []int{16, 256, 4096} {
		b.Run(fmt.Sprintf("window-%d", window), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				file, err := os.Open(path)
				if err != nil {
					b.Fatal(err)
				}
				index, err := IndexFixture(file)
				if err != nil {
					b.Fatal(err)
				}
				source := index.Source(file)
				total := 0
				for j := 0; j < window; j++ {
					packet, err := source.At((j * 7919) % index.Len())
					if err != nil {
						b.Fatal(err)
					}
					total += packet.Size()
				}
				if err := file.Close(); err != nil {
					b.Fatal(err)
				}
				if total == 0 {
					b.Fatal("empty window")
				}
			}
		})
	}
}
