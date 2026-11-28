package link

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"fairlink/classify"
)

func TestGeneratedFixtureRoundTrip(t *testing.T) {
	plan := TrafficPlan{Version: 1, Seed: 15, Streams: []StreamPlan{
		{Flow: "first", FirstSequence: 23, Count: 2, PayloadBytes: 57},
		{Flow: "second", FirstSequence: 24, Count: 1, Mark: 32, PayloadBytes: 10},
	}}
	var a, b bytes.Buffer
	for _, buffer := range []*bytes.Buffer{&a, &b} {
		writer := NewFixtureWriter(buffer)
		first, err := Generate(context.Background(), plan, writer)
		if err != nil || writer.Close() != nil || first.Packets != 3 {
			t.Fatalf("generate %+v %v", first, err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("fixture generator returned different bytes")
	}
	packets, err := ReadFixture(&a)
	if err != nil {
		t.Fatal(err)
	}
	if packets[0].Sequence != 23 || packets[1].Flow != "second" || packets[2].Sequence != 24 {
		t.Fatalf("unexpected ordering: %+v", packets)
	}
	summary, err := Describe(packets)
	if err != nil || summary.Volume.Packets != 3 || len(summary.Digest) != 64 {
		t.Fatalf("fixture summary: %+v %v", summary, err)
	}
}

func TestUDPReceiveCaptureAndReaderReopen(t *testing.T) {
	reader, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := reader.Read(ctx, func(ReceiveEvent) bool { return false }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read: %v", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writer, err := DialUDP(reader.Addr(), 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	envelope := classify.PacketEnvelope{Flow: "solo", Sequence: 44, Mark: 63, Body: []byte{0, 1, 2, 255}}
	sent, err := V1Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if feedback := writer.Send(ctx, sent); feedback.Status != Accepted || feedback.Bytes != sent.Size() {
		t.Fatalf("send: %+v", feedback)
	}
	var wire bytes.Buffer
	report, err := Capture(ctx, reader, CaptureOptions{Expected: 1, EventLimit: 1, Frames: NewMixedFixtureWriter(&wire)})
	if err != nil || report.Malformed != 0 || len(report.Events) != 1 || report.Events[0].Sequence != envelope.Sequence {
		t.Fatalf("capture %+v %v", report, err)
	}
	got, err := ReadFixture(&wire)
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].PacketEnvelope, envelope) {
		t.Fatalf("captured wire %+v %v", got, err)
	}
}

func TestRejectNonLoopbackAndMalformedFrames(t *testing.T) {
	if _, err := DialUDP("192.0.2.1:123", time.Millisecond); err == nil {
		t.Fatal("external target accepted")
	}
	if _, err := ListenUDP("0.0.0.0:0"); err == nil {
		t.Fatal("wildcard listen accepted")
	}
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
	_, err = conn.Write(make([]byte, classify.MaxPacketBytes+30))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = reader.Read(ctx, func(event ReceiveEvent) bool {
		if !errors.Is(event.Err, ErrFrame) {
			t.Errorf("invalid datagram not reported: %+v", event)
		}
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
}
