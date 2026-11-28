package control_test

import (
	"context"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

func v2Frame(t *testing.T, envelope classify.PacketEnvelope) link.Frame {
	t.Helper()
	encoded, err := link.V2Frame(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

type recordingSender struct {
	sent []link.Frame
}

func (s *recordingSender) Send(_ context.Context, frame link.Frame) link.LinkFeedback {
	s.sent = append(s.sent, frame)
	return link.LinkFeedback{Status: link.Accepted, Bytes: frame.Size()}
}

// A v2 CRC failure is metered before classification and never occupies a
// queue or earns send eligibility.
func TestCRCFailureIsMeteredBeforeClassification(t *testing.T) {
	sender := &recordingSender{}
	engine, err := control.NewEngine(baseline(t), pacer.WallClock{}, sender, control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	good := v2Frame(t, packet("voice", 10, 1))
	if _, err := engine.Admit(good); err != nil {
		t.Fatal(err)
	}
	// Record a failed v2 datagram the way the ingress loop does.
	corrupt, err := link.V2Frame(packet("voice", 10, 2))
	if err != nil {
		t.Fatal(err)
	}
	corrupt.Wire[len(corrupt.Wire)-1] ^= 0x10
	if _, err := link.DecodeFrame(corrupt.Wire); err == nil {
		t.Fatal("corrupt frame unexpectedly decoded")
	}
	engine.RecordCRCFailure(len(corrupt.Wire))

	snapshot := engine.Snapshot()
	if snapshot.CRCFailures.Packets != 1 || snapshot.CRCFailures.Bytes != uint64(corrupt.Size()) {
		t.Fatalf("crc metering: %+v", snapshot.CRCFailures)
	}
	if snapshot.Malformed.Packets != 0 {
		t.Fatalf("crc failure counted as malformed: %+v", snapshot.Malformed)
	}
	if snapshot.Totals.Received.Packets != 1 || snapshot.Backlog.Packets != 1 {
		t.Fatalf("crc failure touched admission/queue: %+v %+v", snapshot.Totals, snapshot.Backlog)
	}
	step(t, engine, control.Sent)
	if len(sender.sent) != 1 {
		t.Fatalf("crc failure consumed a send slot: %d sends", len(sender.sent))
	}
	after := engine.Snapshot()
	if after.CRCFailures.Packets != 1 || after.Totals.Sent.Packets != 1 {
		t.Fatalf("post-send accounting: crc=%+v sent=%+v", after.CRCFailures, after.Totals.Sent)
	}
}

// Mixed-version queue accounting charges each frame by its real forwarded
// size, and dispatch preserves each frame's version.
func TestMixedVersionQueueAndSendAccounting(t *testing.T) {
	sender := &recordingSender{}
	start := time.Unix(7, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(baseline(t), clock, sender, control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	envelopeV1 := packet("voice", 10, 1)
	envelopeV2 := packet("voice", 10, 2)
	f1 := frame(t, envelopeV1)
	f2 := v2Frame(t, envelopeV2)
	if f2.Size() != f1.Size()+link.CRCBytes {
		t.Fatalf("v2 should be four bytes larger: %d vs %d", f2.Size(), f1.Size())
	}
	for _, fr := range []link.Frame{f1, f2} {
		if admission, err := engine.Admit(fr); err != nil || admission.Reason != queues.Admitted {
			t.Fatalf("admit: %+v %v", admission, err)
		}
	}
	snapshot := engine.Snapshot()
	if snapshot.Backlog.Packets != 2 || snapshot.Backlog.Bytes != f1.Size()+f2.Size() {
		t.Fatalf("backlog accounting: %+v", snapshot.Backlog)
	}
	if snapshot.Totals.Received.Bytes != uint64(f1.Size()+f2.Size()) {
		t.Fatalf("received bytes: %d", snapshot.Totals.Received.Bytes)
	}

	step(t, engine, control.Sent)
	step(t, engine, control.Sent)
	if len(sender.sent) != 2 {
		t.Fatalf("sends = %d", len(sender.sent))
	}
	if sender.sent[0].Version != link.WireVersion1 || sender.sent[1].Version != link.WireVersion2 {
		t.Fatalf("forwarded versions: %d %d", sender.sent[0].Version, sender.sent[1].Version)
	}
	final := engine.Snapshot()
	if final.Totals.Sent.Packets != 2 || final.Totals.Sent.Bytes != uint64(f1.Size()+f2.Size()) {
		t.Fatalf("sent accounting: %+v", final.Totals.Sent)
	}
	history := engine.History(0, 10)
	var versions []uint8
	var sentBytes int
	for _, event := range history.Events {
		if event.Kind == control.EventSend {
			versions = append(versions, event.Packet.Version)
			sentBytes += event.Packet.Bytes
		}
	}
	if len(versions) != 2 || versions[0] != link.WireVersion1 || versions[1] != link.WireVersion2 {
		t.Fatalf("event versions: %v", versions)
	}
	if sentBytes != f1.Size()+f2.Size() {
		t.Fatalf("event bytes = %d", sentBytes)
	}
}

// A v2 frame whose envelope would classify normally still carries its full
// wire size into pacing reservations.
func TestV2FrameChargesWireSizeAtPacer(t *testing.T) {
	sender := &recordingSender{}
	start := time.Unix(11, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(baseline(t), clock, sender, control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	fr := v2Frame(t, packet("bulk", 0, 1))
	if _, err := engine.Admit(fr); err != nil {
		t.Fatal(err)
	}
	result := step(t, engine, control.Sent)
	if result.Feedback == nil || result.Feedback.Bytes != fr.Size() {
		t.Fatalf("feedback bytes: %+v", result.Feedback)
	}
}
