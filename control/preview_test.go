package control_test

import (
	"testing"

	"fairlink/classify"
	"fairlink/control"
)

func TestPreviewIgnoresDSCPOnlyChange(t *testing.T) {
	packets := []classify.PacketEnvelope{{Flow: "voice-1", Sequence: 1, Body: []byte{1, 2, 3}}}

	previous := withClassDSCP(baseline(t), map[string]uint8{"voice": 46})
	remarked := withClassDSCP(baseline(t), map[string]uint8{"voice": 8})

	report, err := control.PreviewFixture(remarked, &previous, packets)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Changes) != 0 {
		t.Fatalf("DSCP-only change reported as a route change: %+v", report.Changes)
	}
	// The active mark is still visible on the resolved route's class.
	if len(report.Routes) != 1 || report.Routes[0].Class.DSCP != 8 {
		t.Fatalf("active class mark missing from route: %+v", report.Routes)
	}

	// Moving the class to another group is a genuine identity change and must
	// still be reported.
	restructured := remarked
	for i := range restructured.Classes {
		if restructured.Classes[i].Name == "voice" {
			restructured.Classes[i].Group = "data"
		}
	}
	report, err = control.PreviewFixture(restructured, &previous, packets)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Changes) != 1 {
		t.Fatalf("group change should produce one route change, got %+v", report.Changes)
	}
}
