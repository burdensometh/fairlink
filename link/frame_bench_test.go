package link

import (
	"testing"

	"fairlink/classify"
)

func BenchmarkShortDatagramCodec(b *testing.B) {
	envelope := classify.PacketEnvelope{Flow: "voice", Sequence: 76, Mark: 10, Body: make([]byte, 32)}
	b.SetBytes(int64(envelope.Size()))
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		envelope.Sequence = uint64(i)
		frame, err := V1Frame(envelope)
		if err != nil {
			b.Fatal(err)
		}
		decoded, err := DecodeFrame(frame.Wire)
		if err != nil || envelope.Sequence != decoded.Sequence {
			b.Fatalf("codec: %v", err)
		}
	}
}

func BenchmarkCRC32CDatagramCodec(b *testing.B) {
	envelope := classify.PacketEnvelope{Flow: "voice", Sequence: 76, Mark: 10, Body: make([]byte, 32)}
	b.SetBytes(int64(envelope.Size() + CRCBytes))
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		envelope.Sequence = uint64(i)
		frame, err := V2Frame(envelope)
		if err != nil {
			b.Fatal(err)
		}
		decoded, err := DecodeFrame(frame.Wire)
		if err != nil || envelope.Sequence != decoded.Sequence || decoded.Version != WireVersion2 {
			b.Fatalf("v2 codec: %v", err)
		}
	}
}
