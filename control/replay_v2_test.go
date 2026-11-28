package control_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
)

// Replaying a mixed v1/v2 fixture forwards each frame in its own version and
// charges its own complete wire size.
func TestReplayPreservesMixedVersions(t *testing.T) {
	start := time.Unix(100, 0)
	scenario := control.Scenario{
		Version: 1, Start: start,
		Actions: []control.Action{
			{Kind: control.ActionAdmit, First: 0, Count: 2},
			{Kind: control.ActionPump, Budget: 10},
		},
	}
	v1 := frame(t, packet("voice", 10, 1))
	v2 := v2Frame(t, packet("voice", 10, 2))
	frames := []link.Frame{v1, v2}

	// Round-trip through a mixed fixture so the test also covers persistence.
	var stored bytes.Buffer
	writer := link.NewMixedFixtureWriter(&stored)
	for _, fr := range frames {
		if err := writer.AppendFrame(fr); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	loaded, err := link.ReadFixture(&stored)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("load fixture: %+v %v", loaded, err)
	}

	sender := &recordingSender{}
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(baseline(t), clock, sender, control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := control.Replay(context.Background(), engine, clock, scenario, loaded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Final.Backlog.Packets != 0 {
		t.Fatalf("replay left backlog: %+v", report.Final.Backlog)
	}
	if len(sender.sent) != 2 {
		t.Fatalf("sends = %d", len(sender.sent))
	}
	if sender.sent[0].Version != link.WireVersion1 || sender.sent[1].Version != link.WireVersion2 {
		t.Fatalf("replay versions: %d %d", sender.sent[0].Version, sender.sent[1].Version)
	}
	if !bytes.Equal(sender.sent[0].Wire, v1.Wire) || !bytes.Equal(sender.sent[1].Wire, v2.Wire) {
		t.Fatal("replay did not preserve wire bytes")
	}
	if report.Final.Totals.Sent.Bytes != uint64(v1.Size()+v2.Size()) {
		t.Fatalf("replay sent bytes: %d", report.Final.Totals.Sent.Bytes)
	}
}
