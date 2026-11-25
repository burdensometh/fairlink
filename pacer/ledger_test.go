package pacer

import (
	"errors"
	"testing"
	"time"
)

func topology(root, group, child Spec) Topology {
	return Topology{Root: root, Groups: map[string]Spec{"g": group}, Classes: map[string]ClassBudget{"c": {Group: "g", Spec: child}}}
}

func TestFractionalRefillHierarchyAndRollback(t *testing.T) {
	start := time.Unix(0, 0)
	ledger, err := New(topology(Spec{3, 100, 0}, Spec{7, 100, 0}, Spec{13, 100, 0}), start)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := ledger.Reserve("g", "c", 100, start)
	if err != nil || ticket == nil {
		t.Fatalf("initial reservation: %v", err)
	}
	if err := ledger.Settle(ticket, true); err != nil {
		t.Fatal(err)
	}

	expected := start.Add(333333334 * time.Nanosecond)
	check, err := ledger.Check("g", "c", 1, start.Add(333333333*time.Nanosecond))
	if err != nil || !check.At().Equal(expected) || !check.Class.Before(check.Root) {
		t.Fatalf("fractional readiness %+v, %v", check, err)
	}
	ticket, _, err = ledger.Reserve("g", "c", 1, expected)
	if err != nil || ticket == nil {
		t.Fatalf("fractional reservation: %v", err)
	}
	if _, err := ledger.Reconfigured(topology(Spec{3, 100, 0}, Spec{7, 100, 0}, Spec{13, 100, 0}), expected); !errors.Is(err, ErrOutstanding) {
		t.Fatalf("reconfigured an outstanding ticket: %v", err)
	}
	if err := ledger.Settle(ticket, false); err != nil {
		t.Fatal(err)
	}
	if balance := ledger.Snapshot(expected)[0].NanoBytes; balance != 1000000002 {
		t.Fatalf("fractional refund got %d nano-bytes", balance)
	}
	if err := ledger.Settle(ticket, false); !errors.Is(err, ErrReservation) {
		t.Fatalf("ticket reused: %v", err)
	}
}

func TestReloadAndResumePreserveDebt(t *testing.T) {
	start := time.Unix(0, 0)
	old := Spec{BytesPerSecond: 100, BurstBytes: 100, DebtBytes: 20}
	ledger, err := New(topology(old, old, old), start)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _, err := ledger.Reserve("g", "c", 120, start)
	if err != nil || ticket == nil {
		t.Fatalf("reserve into configured debt: %v", err)
	}
	if err := ledger.Settle(ticket, true); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Pause(start); err != nil {
		t.Fatal(err)
	}
	then := start.Add(time.Hour)
	replacement := Spec{BytesPerSecond: 50, BurstBytes: 80}
	ledger, err = ledger.Reconfigured(topology(replacement, replacement, replacement), then)
	if err != nil {
		t.Fatal(err)
	}
	if balance := ledger.Snapshot(then)[0].NanoBytes; balance != -20*Scale {
		t.Fatalf("reload erased the debt: %d", balance)
	}
	if err := ledger.Resume(then); err != nil {
		t.Fatal(err)
	}
	check, err := ledger.Check("g", "c", 1, then)
	if err != nil || !check.At().Equal(then.Add(420*time.Millisecond)) {
		t.Fatalf("resume accrued pause-time credit: %+v %v", check, err)
	}
}
