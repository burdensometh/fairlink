package control_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
)

func engineAt(t *testing.T, start time.Time) (*control.Engine, *pacer.ManualClock) {
	t.Helper()
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(baseline(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	return engine, clock
}

func legacyCheckpoint(t *testing.T, run string, engine *control.Engine) control.Checkpoint {
	t.Helper()
	checkpoint, err := control.NewCheckpoint(run, engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	return control.Checkpoint{Version: control.LegacyCheckpointVersion, Run: run, Snapshot: checkpoint.Snapshot}
}

func TestEngineInstanceIdentityChangesAcrossRestarts(t *testing.T) {
	first, _ := engineAt(t, time.Unix(10, 0))
	second, _ := engineAt(t, time.Unix(10, 0))
	if first.Instance() == "" || !control.ValidInstanceID(first.Instance()) {
		t.Fatalf("first engine has no valid instance identity: %q", first.Instance())
	}
	if first.Instance() == second.Instance() {
		t.Fatalf("separate engine constructions share an instance identity: %q", first.Instance())
	}
	firstAgain, _ := engineAt(t, time.Unix(10, 0))
	if first.Instance() == firstAgain.Instance() {
		t.Fatal("instance identity was reused across constructions")
	}
	snapshot := first.Snapshot()
	if snapshot.InstanceID != first.Instance() {
		t.Fatalf("snapshot identity %q does not match engine %q", snapshot.InstanceID, first.Instance())
	}
}

func TestV2CheckpointCarriesInstanceAndConfirmsWindow(t *testing.T) {
	engine, clock := engineAt(t, time.Unix(1, 0))
	before, err := control.NewCheckpoint("local-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if before.Version != control.CheckpointVersion || before.Instance != engine.Instance() {
		t.Fatalf("v2 checkpoint lost instance identity: %+v", before)
	}
	add(t, engine, packet("voice", 0, 1))
	step(t, engine, control.Sent)
	if _, err := clock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	after, err := control.NewCheckpoint("local-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	window, err := control.Between(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if !window.IdentityConfirmed || window.Instance != engine.Instance() || window.IdentityNote != "" {
		t.Fatalf("same-instance window was not confirmed: %+v", window)
	}
	if window.Traffic.Sent.Packets != 1 {
		t.Fatalf("window traffic: %+v", window.Traffic)
	}
}

func TestRestartedInstancesCannotShareWindowEvenWithPlausibleCursors(t *testing.T) {
	// Two real service processes, same run label. The second replays the same
	// traffic and more, so cursors advance and every counter moves in the
	// expected direction. Only the instance identity gives the restart away.
	first, _ := engineAt(t, time.Unix(100, 0))
	add(t, first, packet("voice", 0, 1))
	step(t, first, control.Sent)
	before, err := control.NewCheckpoint("shared-label", first.Snapshot())
	if err != nil {
		t.Fatal(err)
	}

	second, secondClock := engineAt(t, time.Unix(200, 0))
	add(t, second, packet("voice", 0, 1))
	step(t, second, control.Sent)
	add(t, second, packet("voice", 0, 2))
	step(t, second, control.Sent)
	if _, err := secondClock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	after, err := control.NewCheckpoint("shared-label", second.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if before.Snapshot.EventCursor <= after.Snapshot.EventCursor &&
		after.Snapshot.At.After(before.Snapshot.At) &&
		after.Snapshot.Totals.Sent.Packets >= before.Snapshot.Totals.Sent.Packets {
		// Sanity: the cursors, timestamps and counter directions all look like
		// an ordered continuation of the first process.
	} else {
		t.Fatal("test fixture no longer looks like a plausible continuation")
	}
	if _, err := control.Between(before, after); !errors.Is(err, control.ErrInstanceMismatch) {
		t.Fatalf("expected ErrInstanceMismatch, got %v", err)
	}
	// An explicit group must not override two known, conflicting identities.
	if _, err := control.Between(before, after, control.WindowOptions{Group: "shared-label"}); !errors.Is(err, control.ErrInstanceMismatch) {
		t.Fatalf("group override bypassed instance mismatch: %v", err)
	}
	// Reversing the order cannot launder the mismatch either: the ordering
	// guard refuses the inverted pair before any window is produced.
	if _, err := control.Between(after, before); err == nil {
		t.Fatal("reversed pairing produced a window across two instances")
	}
}

func TestLegacyV1CheckpointsNeedExplicitGroupAndReportUncertainty(t *testing.T) {
	engine, clock := engineAt(t, time.Unix(1, 0))
	before := legacyCheckpoint(t, "old-run", engine)
	if !before.Legacy() {
		t.Fatal("constructed checkpoint is not legacy v1")
	}
	add(t, engine, packet("voice", 0, 1))
	step(t, engine, control.Sent)
	if _, err := clock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	after := legacyCheckpoint(t, "old-run", engine)

	if _, err := control.Between(before, after); !errors.Is(err, control.ErrInstanceUnknown) {
		t.Fatalf("legacy pairing without a group should be refused, got %v", err)
	}
	window, err := control.Between(before, after, control.WindowOptions{Group: "old-run"})
	if err != nil {
		t.Fatal(err)
	}
	if window.IdentityConfirmed || window.Instance != "" || window.IdentityNote == "" {
		t.Fatalf("grouped legacy window must stay unconfirmed and explain why: %+v", window)
	}
	if window.Traffic.Sent.Packets != 1 || window.BytesPerSecond != float64(packet("voice", 0, 1).Size()) {
		t.Fatalf("legacy window arithmetic changed: %+v", window)
	}
	if _, err := control.Between(before, after, control.WindowOptions{Group: "other-label"}); err == nil {
		t.Fatal("group label that differs from the run label was accepted")
	}
}

func TestMixedLegacyAndV2PairStaysUnconfirmed(t *testing.T) {
	engine, clock := engineAt(t, time.Unix(1, 0))
	before := legacyCheckpoint(t, "mixed-run", engine)
	add(t, engine, packet("voice", 0, 1))
	step(t, engine, control.Sent)
	if _, err := clock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	after, err := control.NewCheckpoint("mixed-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.Between(before, after); !errors.Is(err, control.ErrInstanceUnknown) {
		t.Fatalf("mixed pairing without group should be refused, got %v", err)
	}
	window, err := control.Between(before, after, control.WindowOptions{Group: "mixed-run"})
	if err != nil {
		t.Fatal(err)
	}
	if window.IdentityConfirmed || window.Instance != after.Instance {
		t.Fatalf("mixed window should carry the known identity but stay unconfirmed: %+v", window)
	}
}

func TestUpgradeToV2KeepsUnknownIdentity(t *testing.T) {
	engine, _ := engineAt(t, time.Unix(1, 0))
	legacy := legacyCheckpoint(t, "old-run", engine)
	upgraded, err := control.UpgradeToV2(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if upgraded.Version != control.CheckpointVersion || upgraded.Instance != "" {
		t.Fatalf("upgraded checkpoint must remain identity-unknown: %+v", upgraded)
	}
	if err := upgraded.Check(); err != nil {
		t.Fatalf("upgraded checkpoint fails its own audit: %v", err)
	}
	var buffer bytes.Buffer
	if err := control.WriteCheckpoint(&buffer, upgraded); err != nil {
		t.Fatal(err)
	}
	decoded, err := control.ReadCheckpoint(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Version != control.CheckpointVersion || decoded.Instance != "" {
		t.Fatalf("v2 round trip changed the record: %+v", decoded)
	}
	// Upgrading a record that already has an identity is not a legacy upgrade.
	if _, err := control.UpgradeToV2(upgraded); err == nil {
		t.Fatal("upgraded a non-legacy checkpoint")
	}
}

func TestFailedUpgradeAndConversionPreserveTheOriginalFile(t *testing.T) {
	engine, _ := engineAt(t, time.Unix(1, 0))
	legacy := legacyCheckpoint(t, "old-run", engine)
	path := filepath.Join(t.TempDir(), "legacy.json")
	if err := control.SaveCheckpoint(path, legacy); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with conservation: claim sent packets that were never enqueued.
	corrupted := legacy
	corrupted.Snapshot.Totals.Sent.Packets = 99
	corrupted.Snapshot.Totals.Sent.Bytes = 99
	corruptedPath := filepath.Join(t.TempDir(), "corrupt.json")
	payload, err := json.Marshal(corrupted)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptedPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	bad, loadErr := control.LoadCheckpoint(corruptedPath)
	if loadErr == nil {
		if _, err := control.UpgradeToV2(bad); err == nil {
			t.Fatal("conservation failure did not block the upgrade")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("failed conversion modified the original checkpoint file")
	}

	// A successful in-place upgrade atomically replaces the file with v2.
	good, err := control.LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	upgraded, err := control.UpgradeToV2(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.SaveCheckpoint(path, upgraded); err != nil {
		t.Fatal(err)
	}
	reloaded, err := control.LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Version != control.CheckpointVersion || reloaded.Instance != "" {
		t.Fatalf("in-place upgrade produced %+v", reloaded)
	}
}

func TestCheckpointRejectsMalformedIdentityFields(t *testing.T) {
	engine, _ := engineAt(t, time.Unix(1, 0))
	good, err := control.NewCheckpoint("local-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*control.Checkpoint){
		func(c *control.Checkpoint) { c.Version = 3 },
		func(c *control.Checkpoint) { c.Version = control.LegacyCheckpointVersion },
		func(c *control.Checkpoint) { c.Instance = "bad name!" },
	} {
		bad := good
		mutate(&bad)
		if bad.Version == control.LegacyCheckpointVersion {
			bad.Instance = "inst-surprise"
		}
		if err := bad.Check(); err == nil {
			t.Fatalf("accepted malformed checkpoint: %+v", bad)
		}
	}
	snapshot := engine.Snapshot()
	snapshot.InstanceID = "not a valid identity"
	if _, err := control.NewCheckpoint("local-run", snapshot); err == nil {
		t.Fatal("accepted a snapshot with an invalid instance identity")
	}
}
