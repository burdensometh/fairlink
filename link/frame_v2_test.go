package link

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"fairlink/classify"
)

func sampleEnvelope() classify.PacketEnvelope {
	return classify.PacketEnvelope{Flow: "voice-a", Sequence: 99, Mark: 10, Body: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
}

func TestV2FrameRoundTripAndCRCTrailer(t *testing.T) {
	envelope := sampleEnvelope()
	frame, err := V2Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Version != WireVersion2 {
		t.Fatalf("version = %d", frame.Version)
	}
	wantSize := envelope.Size() + CRCBytes
	if frame.Size() != wantSize || len(frame.Wire) != wantSize {
		t.Fatalf("v2 size = %d, want %d", frame.Size(), wantSize)
	}
	if frame.Wire[4] != WireVersion2 {
		t.Fatalf("wire version byte = %d", frame.Wire[4])
	}
	decoded, err := DecodeFrame(frame.Wire)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Version != WireVersion2 || !bytes.Equal(decoded.Body, envelope.Body) ||
		decoded.Sequence != envelope.Sequence || decoded.Flow != envelope.Flow || decoded.Mark != envelope.Mark {
		t.Fatalf("v2 round trip lost identity: %+v", decoded)
	}
	if !bytes.Equal(decoded.Wire, frame.Wire) {
		t.Fatal("decoded frame did not retain wire bytes")
	}
}

func TestV2CRCFailureIsDistinctError(t *testing.T) {
	frame, err := V2Frame(sampleEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), frame.Wire...)
	corrupt[len(corrupt)-1] ^= 0xFF
	_, err = DecodeFrame(corrupt)
	if !errors.Is(err, ErrFrameCRC) {
		t.Fatalf("corrupt CRC error = %v, want ErrFrameCRC", err)
	}
	// A structurally broken datagram remains a generic frame error.
	badMagic := append([]byte(nil), frame.Wire...)
	badMagic[0] = 'X'
	_, err = DecodeFrame(badMagic)
	if !errors.Is(err, ErrFrame) || errors.Is(err, ErrFrameCRC) {
		t.Fatalf("structural error = %v", err)
	}
	// Unknown version is reported distinctly and not as a checksum failure.
	badVersion := append([]byte(nil), frame.Wire...)
	badVersion[4] = 7
	_, err = DecodeFrame(badVersion)
	if !errors.Is(err, ErrFrameVersion) || errors.Is(err, ErrFrameCRC) {
		t.Fatalf("version error = %v", err)
	}
}

func TestV1AndV2MixedFixturePreservesVersionsAndPayloads(t *testing.T) {
	envelope := sampleEnvelope()
	v1, err := V1Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := V2Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	v2.Sequence++
	v2, err = V2Frame(v2.PacketEnvelope)
	if err != nil {
		t.Fatal(err)
	}

	var buffer bytes.Buffer
	writer := NewMixedFixtureWriter(&buffer)
	for _, frame := range []Frame{v1, v2} {
		if err := writer.AppendFrame(frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buffer.String(), FixtureHeaderV2+"\n") {
		t.Fatalf("mixed fixture header: %q", buffer.String()[:24])
	}
	frames, err := ReadFixture(&buffer)
	if err != nil || len(frames) != 2 {
		t.Fatalf("read mixed fixture: %+v %v", frames, err)
	}
	if frames[0].Version != WireVersion1 || frames[1].Version != WireVersion2 {
		t.Fatalf("versions not preserved: %d %d", frames[0].Version, frames[1].Version)
	}
	if !bytes.Equal(frames[0].Wire, v1.Wire) || !bytes.Equal(frames[1].Wire, v2.Wire) {
		t.Fatal("wire bytes were not preserved")
	}
	if !bytes.Equal(frames[1].Body, envelope.Body) {
		t.Fatal("payload not preserved")
	}
	summary, err := Describe(frames)
	if err != nil || summary.V1Frames != 1 || summary.V2Frames != 1 ||
		summary.Volume.Packets != 2 || summary.Volume.Bytes != v1.Size()+v2.Size() {
		t.Fatalf("mixed summary: %+v %v", summary, err)
	}

	// A v1-only fixture must reject a v2 record.
	var v1Only bytes.Buffer
	strict := NewFixtureWriter(&v1Only)
	if err := strict.AppendFrame(v2); err == nil {
		t.Fatal("v1 fixture accepted a v2 frame")
	}
}

func TestV1FixtureHeaderStillRejectsV2(t *testing.T) {
	v2, err := V2Frame(sampleEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	buffer.WriteString(FixtureHeaderV1 + "\n")
	buffer.WriteString(bytesToHex(v2.Wire))
	buffer.WriteString("\n")
	if _, err := ReadFixture(&buffer); err == nil {
		t.Fatal("v1-header fixture accepted a v2 record")
	}
}

func TestMixedFramesOverUDP(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writer, err := DialUDP(reader.Addr(), 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	envelope := sampleEnvelope()
	v1, err := V1Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	v2Envelope := envelope
	v2Envelope.Sequence++
	v2, err := V2Frame(v2Envelope)
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := V2Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	corrupt.Sequence++
	corrupt, err = V2Frame(corrupt.PacketEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	corrupt.Wire[len(corrupt.Wire)-1] ^= 0x01

	if fb := writer.Send(ctx, v1); fb.Status != Accepted || fb.Bytes != v1.Size() {
		t.Fatalf("v1 send: %+v", fb)
	}
	if fb := writer.Send(ctx, v2); fb.Status != Accepted || fb.Bytes != v2.Size() {
		t.Fatalf("v2 send: %+v", fb)
	}
	if fb := writer.Send(ctx, corrupt); fb.Status != Accepted {
		t.Fatalf("writer does not validate CRC: %+v", fb)
	}

	probe, err := NewProbe(10)
	if err != nil {
		t.Fatal(err)
	}
	received := make([]Frame, 0, 2)
	crcFailures := 0
	observed := 0
	err = reader.Read(ctx, func(event ReceiveEvent) bool {
		probe.Record(event)
		observed++
		if event.Err != nil {
			if errors.Is(event.Err, ErrFrameCRC) {
				crcFailures++
			}
		} else {
			received = append(received, event.Frame)
		}
		return observed < 3
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(received) != 2 || received[0].Version != WireVersion1 || received[1].Version != WireVersion2 {
		t.Fatalf("mixed receive: %+v", received)
	}
	if crcFailures != 1 {
		t.Fatalf("crc failures = %d, want 1", crcFailures)
	}
	report := probe.Report()
	if report.V1Packets != 1 || report.V2Packets != 1 || report.CRCFailures != 1 || report.Malformed != 0 {
		t.Fatalf("probe report: %+v", report)
	}
	if report.Bytes != uint64(v1.Size()+v2.Size()) {
		t.Fatalf("probe bytes = %d, want %d", report.Bytes, v1.Size()+v2.Size())
	}
}

func TestV1ForwardingIsByteExact(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writer, err := DialUDP(reader.Addr(), 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	// Hand-craft a v1 datagram and feed its exact bytes through DecodeFrame.
	envelope := sampleEnvelope()
	raw, err := Encode(envelope, nil)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeFrame(raw)
	if err != nil || decoded.Version != WireVersion1 {
		t.Fatalf("decode v1: %v", err)
	}
	if fb := writer.Send(ctx, decoded); fb.Status != Accepted || fb.Bytes != len(raw) {
		t.Fatalf("forward: %+v", fb)
	}
	var got [MaxWireBytes + 1]byte
	n, _, err := reader.conn.ReadFromUDPAddrPort(got[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:n], raw) {
		t.Fatal("v1 datagram was not forwarded byte-for-byte")
	}
}

func TestOversizedDatagramRejected(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	addr, err := net.ResolveUDPAddr("udp", reader.Addr())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, MaxWireBytes+30)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = reader.Read(ctx, func(event ReceiveEvent) bool {
		if !errors.Is(event.Err, ErrFrame) {
			t.Errorf("oversized datagram not reported as ErrFrame: %+v", event)
		}
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
}

func bytesToHex(payload []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 2*len(payload))
	for i, b := range payload {
		out[2*i] = digits[b>>4]
		out[2*i+1] = digits[b&0x0F]
	}
	return string(out)
}
