package link

import (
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
