package control_test

import (
	"testing"
	"time"

	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

// reservedConfig builds on the committed v1 config but gives voice a shared
// queue reservation and tightens the global limits so reclaim is reachable
// without large traffic volumes. Test packets carry a 3-byte body; bulk
// flows are 6 name bytes (25-byte packets) and voice flows 7 (26-byte).
func reservedConfig(t *testing.T) control.Config {
	t.Helper()
	config := baseline(t)
	// Three bulk packets fill the global packet ceiling, so the first reserved
	// voice arrival can only join by reclaiming borrowable backlog. The byte
	// ceiling is loose enough to hold every queued packet but still rejects
	// reservation totals when they are overbooked.
	config.GlobalQueue = queues.Limits{Packets: 3, Bytes: 120}
	for i := range config.Classes {
		switch config.Classes[i].Name {
		case "voice":
			config.Classes[i].Queue.Limits = queues.Limits{Packets: 8, Bytes: 400}
			config.Classes[i].Queue.Overflow = queues.DropTail
			config.Classes[i].Queue.Reserved = &queues.Limits{Packets: 2, Bytes: 60}
		case "bulk":
			// The committed class limit is two packets; raise it so the
			// borrowable bulk backlog can actually build up, and use
			// deterministic drops instead of head eviction in this scenario.
			config.Classes[i].Queue.Limits = queues.Limits{Packets: 8, Bytes: 400}
			config.Classes[i].Queue.Overflow = queues.DropTail
		case "signal":
			config.Classes[i].Queue.Limits = queues.Limits{Packets: 8, Bytes: 400}
		}
	}
	return config
}

func TestEngineReclaimsBorrowableBacklogForReservedClass(t *testing.T) {
	config := reservedConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	// Three bulk packets (default class) fill three of the four global slots;
	// bulk has no reservation so all of its backlog is borrowable.
	add(t, engine, packet("bulk-1", 0, 1))
	add(t, engine, packet("bulk-2", 0, 2))
	add(t, engine, packet("bulk-3", 0, 3))

	// The first reserved voice packet reclaims the most recent bulk tail.
	admission := add(t, engine, packet("voice-1", 0, 4))
	if admission.Reclaimed == nil || len(admission.Reclaimed) != 1 {
		t.Fatalf("expected one reclaimed packet: %+v", admission)
	}
	victim := admission.Reclaimed[0]
	if victim.Class != "bulk" || victim.Reason != queues.ReclaimedBacklog {
		t.Fatalf("unexpected sacrifice record: %+v", victim)
	}
	if victim.Slot.Packet.Sequence != 3 {
		t.Fatalf("reclaimed packet should be the bulk tail seq 3: %+v", victim.Slot.Packet)
	}
	snapshot := engine.Snapshot()
	// Reclaim removes one packet and admits another, so the global depth is
	// conserved at the ceiling rather than increased.
	if snapshot.Backlog.Packets != 3 {
		t.Fatalf("reclaim must conserve the global packet count: %+v", snapshot.Backlog)
	}
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("conservation audit after reclaim: %v", err)
	}
	var bulkDepth, voiceDepth *queues.ClassDepth
	for i := range snapshot.Queues {
		switch snapshot.Queues[i].Class {
		case "bulk":
			bulkDepth = &snapshot.Queues[i]
		case "voice":
			voiceDepth = &snapshot.Queues[i]
		}
	}
	if bulkDepth == nil || voiceDepth == nil {
		t.Fatalf("missing queue depths: %+v", snapshot.Queues)
	}
	if bulkDepth.Packets != 2 || voiceDepth.Packets != 1 {
		t.Fatalf("depths after reclaim: bulk=%+v voice=%+v", bulkDepth, voiceDepth)
	}
	if voiceDepth.Reserved == nil || voiceDepth.Reserved.Packets != 2 ||
		voiceDepth.Borrowed.Packets != 0 {
		t.Fatalf("voice reservation exposure: %+v", voiceDepth)
	}
	if bulkDepth.Reserved != nil || bulkDepth.Borrowed.Packets != 2 {
		t.Fatalf("bulk should be fully borrowable: %+v", bulkDepth)
	}
}

func TestEngineReservationReclaimIsAtomicAndAuditable(t *testing.T) {
	config := reservedConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	// Two borrowable bulk packets leave two global slots, which the reserved
	// voice class fills. The second voice packet reclaims one bulk tail.
	add(t, engine, packet("bulk-1", 0, 1))
	add(t, engine, packet("bulk-2", 0, 2))
	add(t, engine, packet("voice-1", 0, 3))
	add(t, engine, packet("voice-2", 0, 4)) // reclaims one bulk tail, voice at its reserve

	// The third voice packet is outside the two-packet reservation, so the
	// reclaim path never applies even though a borrowable bulk packet remains.
	// The ordinary drop policy rejects it without touching any queue.
	before := engine.Snapshot()
	admission, err := engine.Admit(packet("voice-3", 0, 5))
	if err != nil {
		t.Fatal(err)
	}
	if admission.Reason != queues.GlobalLimit || len(admission.Reclaimed) != 0 {
		t.Fatalf("expected global-limit rejection: %+v", admission)
	}
	after := engine.Snapshot()
	if after.Backlog != before.Backlog {
		t.Fatalf("failed admission changed backlog: before=%+v after=%+v", before.Backlog, after.Backlog)
	}
	if err := after.Audit(); err != nil {
		t.Fatalf("conservation audit after rejected reclaim: %v", err)
	}
}

func TestReloadRejectsReservationsExceedingGlobalQueue(t *testing.T) {
	config := reservedConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	overbooked := config
	for i := range overbooked.Classes {
		if overbooked.Classes[i].Name == "signal" {
			// Signal's class limit allows 8 packets, but the 3-packet global
			// ceiling cannot hold voice's 2 plus signal's 3 reservations.
			overbooked.Classes[i].Queue.Reserved = &queues.Limits{Packets: 3, Bytes: 60}
		}
	}
	// The configuration compiler rejects the overbooked contract before the
	// running engine is touched, so Reload surfaces the validation failure and
	// the active generation stays unchanged.
	if err := overbooked.Check(); err == nil {
		t.Fatal("configuration check accepted reservations exceeding the global queue")
	}
	if _, err := engine.Reload(overbooked, 1); err == nil {
		t.Fatal("reload accepted overbooked reservations")
	}
	snapshot := engine.Snapshot()
	if snapshot.Generation != 1 {
		t.Fatalf("rejected reload changed generation: %d", snapshot.Generation)
	}
}

func TestReloadAcceptsReservationThatFitsGlobalQueue(t *testing.T) {
	config := reservedConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	withSignal := config
	for i := range withSignal.Classes {
		if withSignal.Classes[i].Name == "signal" {
			// voice reserves 2 packets and signal 1, within the 3-packet
			// global ceiling; the byte totals also fit.
			withSignal.Classes[i].Queue.Reserved = &queues.Limits{Packets: 1, Bytes: 30}
		}
	}
	generation, err := engine.Reload(withSignal, 1)
	if err != nil {
		t.Fatalf("fitting reservations must reload: %v", err)
	}
	if generation != 2 {
		t.Fatalf("unexpected generation: %d", generation)
	}
	for _, depth := range engine.Snapshot().Queues {
		if depth.Class == "signal" && (depth.Reserved == nil || depth.Reserved.Packets != 1) {
			t.Fatalf("signal reservation not active after reload: %+v", depth)
		}
	}
}

func TestDisablingReservationRestoresPlainQueuePolicy(t *testing.T) {
	config := reservedConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("bulk-1", 0, 1))
	add(t, engine, packet("bulk-2", 0, 2))
	add(t, engine, packet("bulk-3", 0, 3))
	// With the reservation active, voice reclaims a bulk tail.
	if admission := add(t, engine, packet("voice-1", 0, 4)); len(admission.Reclaimed) != 1 {
		t.Fatalf("reservation should reclaim: %+v", admission)
	}

	plain := config
	for i := range plain.Classes {
		plain.Classes[i].Queue.Reserved = nil
	}
	if _, err := engine.Reload(plain, 1); err != nil {
		t.Fatal(err)
	}
	// The global ceiling is still full. Without any reservation the next voice
	// arrival follows the ordinary policy and must never reclaim; voice is a
	// drop-tail class in this configuration.
	admission, err := engine.Admit(packet("voice-2", 0, 5))
	if err != nil {
		t.Fatal(err)
	}
	if admission.Reason != queues.GlobalLimit || admission.Reclaimed != nil {
		t.Fatalf("plain policy still reclaimed: %+v", admission)
	}
	if err := engine.Snapshot().Audit(); err != nil {
		t.Fatal(err)
	}
}

func TestReservedTrafficDispatchesAfterReclaim(t *testing.T) {
	config := reservedConfig(t)
	clock := pacer.NewManualClock(time.Unix(1, 0))
	engine, err := control.NewEngine(config, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("bulk-1", 0, 1))
	add(t, engine, packet("bulk-2", 0, 2))
	add(t, engine, packet("bulk-3", 0, 3))
	admission := add(t, engine, packet("voice-1", 0, 4))
	if len(admission.Reclaimed) != 1 {
		t.Fatalf("reclaim: %+v", admission)
	}
	// Every queued packet eventually dispatches and the ledger stays consistent.
	for range engine.Snapshot().Backlog.Packets {
		step(t, engine, control.Sent)
	}
	snapshot := engine.Snapshot()
	if snapshot.Backlog.Packets != 0 {
		t.Fatalf("backlog did not drain: %+v", snapshot.Backlog)
	}
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit after draining reclaimed traffic: %v", err)
	}
}
