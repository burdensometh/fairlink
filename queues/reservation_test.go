package queues

import (
	"testing"
	"time"

	"fairlink/classify"
)

func reservationPolicies() map[string]Policy {
	return map[string]Policy{
		"voice": {
			Limits:   Limits{Packets: 8, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"bulk": {
			Limits:   Limits{Packets: 8, Bytes: 1000},
			Overflow: DropHead,
		},
	}
}

func envelope(flow string, seq uint64, body int) classify.PacketEnvelope {
	return classify.PacketEnvelope{Flow: flow, Sequence: seq, Body: make([]byte, body)}
}

func mustEnqueue(t *testing.T, q *Store, name string, seq uint64, body int) Verdict {
	t.Helper()
	verdict, err := q.Enqueue(envelope(name, seq, body),
		classify.Match{Class: classify.FlowClass{Name: name}, Generation: 1}, time.Time{})
	if err != nil {
		t.Fatalf("enqueue %s/%d: %v", name, seq, err)
	}
	return verdict
}

func ids(queue *classQueue) []uint64 {
	out := make([]uint64, 0, queue.ring.count)
	for offset := range queue.ring.count {
		out = append(out, queue.ring.at(offset).ID)
	}
	return out
}

func TestReservationReclaimsBorrowedTailAndKeepsFIFO(t *testing.T) {
	q, err := New(Limits{Packets: 3, Bytes: 1000}, reservationPolicies())
	if err != nil {
		t.Fatal(err)
	}
	first := mustEnqueue(t, q, "bulk", 1, 4)  // size 24
	second := mustEnqueue(t, q, "bulk", 2, 4) // size 24
	third := mustEnqueue(t, q, "bulk", 3, 4)  // global now 3/3 packets

	verdict := mustEnqueue(t, q, "voice", 1, 5) // size 26, within reservation
	if verdict.Reason != Admitted || verdict.ID == 0 {
		t.Fatalf("reserved admission refused: %+v", verdict)
	}
	if len(verdict.Reclaimed) != 1 {
		t.Fatalf("expected one sacrifice, got %+v", verdict.Reclaimed)
	}
	victim := verdict.Reclaimed[0]
	if victim.Class != "bulk" || victim.Reason != ReclaimedBacklog || victim.Slot.ID != third.ID {
		t.Fatalf("wrong sacrifice record: %+v", victim)
	}
	bulk := q.classes["bulk"]
	if got := ids(bulk); got[0] != first.ID || got[1] != second.ID || len(got) != 2 {
		t.Fatalf("bulk FIFO was not preserved: %v", got)
	}
	if got := q.Depth(); got != (Depth{Packets: 3, Bytes: 24 + 24 + 26}) {
		t.Fatalf("global depth after reclaim: %+v", got)
	}
	voice := q.classes["voice"]
	if voice.ring.count != 1 || voice.bytes != 26 {
		t.Fatalf("voice queue: count=%d bytes=%d", voice.ring.count, voice.bytes)
	}
}

func TestReservationByteCeilingDrivesMultipleReclaims(t *testing.T) {
	policies := map[string]Policy{
		"alpha": {
			Limits:   Limits{Packets: 5, Bytes: 500},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 52},
		},
		"beta": {Limits: Limits{Packets: 8, Bytes: 500}, Overflow: DropTail},
	}
	// beta packets are 20 bytes (flow "beta" is 4 bytes + 16 header); global
	// byte ceiling binds long before the packet ceiling.
	q, err := New(Limits{Packets: 10, Bytes: 60}, policies)
	if err != nil {
		t.Fatal(err)
	}
	mustEnqueue(t, q, "beta", 1, 0)
	older := mustEnqueue(t, q, "beta", 2, 0)
	newer := mustEnqueue(t, q, "beta", 3, 0)
	if q.Depth().Bytes != 60 {
		t.Fatalf("setup depth: %+v", q.Depth())
	}

	// alpha packet size 26 (16 + 5 flow + 5 body). Freeing one 20-byte tail
	// leaves 66 bytes, still over 60; the second tail frees enough.
	verdict := mustEnqueue(t, q, "alpha", 1, 5)
	if verdict.Reason != Admitted || len(verdict.Reclaimed) != 2 {
		t.Fatalf("expected two sacrifices, got %+v", verdict)
	}
	if verdict.Reclaimed[0].Slot.ID != newer.ID || verdict.Reclaimed[1].Slot.ID != older.ID {
		t.Fatalf("tail order wrong: %+v", verdict.Reclaimed)
	}
	if q.classes["beta"].ring.count != 1 || q.Depth().Bytes != 20+26 {
		t.Fatalf("depths after reclaim: beta=%+v global=%+v", q.classes["beta"].ring.count, q.Depth())
	}
}

func TestReservationOfVictimQueueIsNeverReclaimed(t *testing.T) {
	policies := map[string]Policy{
		"voice": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"bulk": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
	}
	q, err := New(Limits{Packets: 6, Bytes: 1000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	protected := make([]uint64, 0, 2)
	for seq := uint64(1); seq <= 5; seq++ {
		v := mustEnqueue(t, q, "bulk", seq, 4)
		if seq <= 2 {
			protected = append(protected, v.ID)
		}
	}
	mustEnqueue(t, q, "voice", 1, 5) // 6/6, first reserved voice packet

	// The second reserved voice admission reclaims one borrowable bulk tail;
	// bulk must never fall below its two reserved heads.
	mustEnqueue(t, q, "voice", 2, 5)
	if got := ids(q.classes["bulk"]); len(got) != 4 || got[0] != protected[0] || got[1] != protected[1] {
		t.Fatalf("bulk after reclaim: %v", got)
	}

	// Voice now holds its full 2-packet reservation, so a third voice packet
	// falls outside the contract and the existing drop policy applies even
	// though bulk still carries borrowable packets.
	verdict := mustEnqueue(t, q, "voice", 4, 5)
	if verdict.Reason != GlobalLimit || len(verdict.Reclaimed) != 0 {
		t.Fatalf("over-reservation arrival should hit policy: %+v", verdict)
	}
	if got := ids(q.classes["bulk"]); len(got) != 4 {
		t.Fatalf("failed admission mutated bulk: %v", got)
	}
}

func TestFailedReclaimIsAtomicAndLeavesEveryQueueUntouched(t *testing.T) {
	policies := map[string]Policy{
		"voice": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"bulk": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
	}
	q, err := New(Limits{Packets: 4, Bytes: 1000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	// Both queues fill exactly to their two-packet reservations, so no packet
	// anywhere is borrowable when the next reserved voice arrival competes.
	protected1 := mustEnqueue(t, q, "bulk", 1, 4)
	protected2 := mustEnqueue(t, q, "bulk", 2, 4)
	mustEnqueue(t, q, "voice", 1, 5)
	mustEnqueue(t, q, "voice", 2, 5)

	beforeBulk := append([]uint64(nil), ids(q.classes["bulk"])...)
	beforeVoice := append([]uint64(nil), ids(q.classes["voice"])...)
	beforeDepth := q.Depth()

	// Nothing is borrowable, so this reserved voice packet cannot be admitted
	// and every original queue has to remain exactly as it was.
	verdict := mustEnqueue(t, q, "voice", 3, 5)
	if verdict.Reason != GlobalLimit || verdict.ID != 0 || len(verdict.Reclaimed) != 0 {
		t.Fatalf("expected clean global-limit refusal: %+v", verdict)
	}
	if got := ids(q.classes["bulk"]); !equalIDs(got, beforeBulk) {
		t.Fatalf("bulk changed on failed reclaim: %v vs %v", got, beforeBulk)
	}
	if got := ids(q.classes["voice"]); !equalIDs(got, beforeVoice) {
		t.Fatalf("voice changed on failed reclaim: %v vs %v", got, beforeVoice)
	}
	if q.Depth() != beforeDepth {
		t.Fatalf("global depth changed: %+v vs %+v", q.Depth(), beforeDepth)
	}
	if head := q.classes["bulk"].ring.at(0).ID; head != protected1.ID {
		t.Fatalf("bulk head identity changed: got %d want %d", head, protected2.ID)
	}
}

func TestClearingEveryBorrowablePacketStillInsufficientIsAtomic(t *testing.T) {
	policies := map[string]Policy{
		"alpha": {
			Limits:   Limits{Packets: 5, Bytes: 400},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"beta": {
			Limits:   Limits{Packets: 5, Bytes: 400},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"gamma": {Limits: Limits{Packets: 8, Bytes: 400}, Overflow: DropTail},
	}
	// The protected beta packets are larger than beta's reserved byte figure,
	// which is legal: the reservation boundary is packet-based and the class
	// byte limit still holds. After both borrowable gamma tails are removed,
	// the protected beta backlog alone leaves no room for the alpha packet, so
	// the whole reclaim transaction must leave every queue untouched.
	q, err := New(Limits{Packets: 10, Bytes: 300}, policies)
	if err != nil {
		t.Fatal(err)
	}
	// beta/body 100 -> 16+4+100 = 120 bytes each; both sit in beta's reserve.
	beta1 := mustEnqueue(t, q, "beta", 1, 100)
	beta2 := mustEnqueue(t, q, "beta", 2, 100)
	// gamma/body 0 -> 16+5 = 21 bytes each; both are fully borrowable.
	gamma1 := mustEnqueue(t, q, "gamma", 1, 0)
	gamma2 := mustEnqueue(t, q, "gamma", 2, 0)
	if q.Depth().Bytes != 120+120+21+21 {
		t.Fatalf("setup depth: %+v", q.Depth())
	}
	before := q.Depth()

	// alpha/body 40 -> 16+5+40 = 61 bytes, within alpha's reservation. Even
	// reclaiming both gamma tails leaves 240+61 = 301 bytes, over the ceiling.
	verdict := mustEnqueue(t, q, "alpha", 1, 40)
	if verdict.Reason != GlobalLimit || len(verdict.Reclaimed) != 0 {
		t.Fatalf("expected refusal without partial reclaim: %+v", verdict)
	}
	if q.Depth() != before {
		t.Fatalf("depth changed after impossible reclaim: %+v vs %+v", q.Depth(), before)
	}
	if got := ids(q.classes["gamma"]); len(got) != 2 || got[0] != gamma1.ID || got[1] != gamma2.ID {
		t.Fatalf("borrowable gamma backlog was disturbed: %v", got)
	}
	if got := ids(q.classes["beta"]); len(got) != 2 || got[0] != beta1.ID || got[1] != beta2.ID {
		t.Fatalf("beta reservation was violated: %v", got)
	}
	if q.classes["alpha"].ring.count != 0 {
		t.Fatal("alpha queue should stay empty")
	}

	// A smaller reserved alpha packet (body 19 -> 40 bytes) fits only after
	// both gamma tails leave (240+40 = 280, while one gamma removed still
	// leaves 301), proving the same borrowable set works when the contract can
	// actually be honored.
	fit := mustEnqueue(t, q, "alpha", 2, 19)
	if fit.Reason != Admitted || len(fit.Reclaimed) != 2 {
		t.Fatalf("smaller reserved arrival should reclaim both tails: %+v", fit)
	}
	if q.classes["gamma"].ring.count != 0 {
		t.Fatal("expected both borrowable gamma packets to be reclaimed")
	}
	if q.classes["beta"].ring.count != 2 {
		t.Fatal("reserved beta packets must survive")
	}
}

func TestReservationWithBackpressureReportsWouldBlock(t *testing.T) {
	policies := map[string]Policy{
		"voice": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: Backpressure,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"bulk": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 100},
		},
		"gamma": {Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropTail},
	}
	// Global packet ceiling 5. Both reserved classes fill their two-packet
	// contract and one fully borrowable gamma packet occupies the last slot.
	q, err := New(Limits{Packets: 5, Bytes: 1000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	bulk1 := mustEnqueue(t, q, "bulk", 1, 4)
	bulk2 := mustEnqueue(t, q, "bulk", 2, 4)
	voice1 := mustEnqueue(t, q, "voice", 1, 5)
	voice2 := mustEnqueue(t, q, "voice", 2, 5)
	gamma := mustEnqueue(t, q, "gamma", 1, 3) // 5/5, borrowable
	if q.Depth().Packets != 5 {
		t.Fatalf("setup depth: %+v", q.Depth())
	}

	// The next voice packet would be the queue's third, outside its two-packet
	// reservation, so reclamation never applies even though gamma holds a
	// borrowable packet. Backpressure must report the global block and leave
	// every queue untouched.
	before := q.Depth()
	blocked := mustEnqueue(t, q, "voice", 3, 5)
	if blocked.Reason != WouldBlockGlobal || blocked.ID != 0 || len(blocked.Reclaimed) != 0 {
		t.Fatalf("expected a clean backpressure block: %+v", blocked)
	}
	if q.Depth() != before {
		t.Fatalf("blocked admission mutated backlog: %+v vs %+v", q.Depth(), before)
	}
	if got := ids(q.classes["bulk"]); len(got) != 2 || got[0] != bulk1.ID || got[1] != bulk2.ID {
		t.Fatalf("protected bulk queue changed: %v", got)
	}
	if got := ids(q.classes["voice"]); len(got) != 2 || got[0] != voice1.ID || got[1] != voice2.ID {
		t.Fatalf("voice queue changed on a blocked admission: %v", got)
	}
	if got := ids(q.classes["gamma"]); len(got) != 1 || got[0] != gamma.ID {
		t.Fatalf("borrowable gamma backlog changed: %v", got)
	}
}

func TestNoReservationsFollowExistingQueuePolicy(t *testing.T) {
	policies := map[string]Policy{
		"a": {Limits: Limits{Packets: 4, Bytes: 1000}, Overflow: DropTail},
		"b": {Limits: Limits{Packets: 4, Bytes: 1000}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 2, Bytes: 1000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	mustEnqueue(t, q, "a", 1, 0)
	mustEnqueue(t, q, "b", 1, 0)
	verdict := mustEnqueue(t, q, "a", 2, 0)
	if verdict.Reason != GlobalLimit || verdict.Reclaimed != nil {
		t.Fatalf("reservation-free config reclaimed backlog: %+v", verdict)
	}
}

func TestReclaimVisitsVictimsInDeterministicOrder(t *testing.T) {
	policies := map[string]Policy{
		"alpha": {
			Limits:   Limits{Packets: 6, Bytes: 1000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 3, Bytes: 300},
		},
		"beta":  {Limits: Limits{Packets: 6, Bytes: 1000}, Overflow: DropTail},
		"gamma": {Limits: Limits{Packets: 6, Bytes: 1000}, Overflow: DropTail},
		"zeta":  {Limits: Limits{Packets: 6, Bytes: 1000}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 3, Bytes: 1000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	mustEnqueue(t, q, "beta", 1, 0)
	mustEnqueue(t, q, "gamma", 1, 0)
	mustEnqueue(t, q, "zeta", 1, 0)

	reclaimedClasses := make([]string, 0, 3)
	for seq := uint64(1); seq <= 3; seq++ {
		v := mustEnqueue(t, q, "alpha", seq, 0)
		if v.Reason != Admitted || len(v.Reclaimed) != 1 {
			t.Fatalf("alpha %d: %+v", seq, v)
		}
		reclaimedClasses = append(reclaimedClasses, v.Reclaimed[0].Class)
	}
	want := []string{"beta", "gamma", "zeta"}
	if !equalStrings(reclaimedClasses, want) {
		t.Fatalf("sacrifice order %v, want %v", reclaimedClasses, want)
	}
}

func TestPopBackAcrossRingWrapAndAccounting(t *testing.T) {
	policies := map[string]Policy{
		"voice": {
			Limits:   Limits{Packets: 8, Bytes: 2000},
			Overflow: DropTail,
			Reserved: &Limits{Packets: 2, Bytes: 200},
		},
		"bulk":  {Limits: Limits{Packets: 8, Bytes: 2000}, Overflow: DropTail},
		"gamma": {Limits: Limits{Packets: 8, Bytes: 2000}, Overflow: DropTail},
	}
	q, err := New(Limits{Packets: 12, Bytes: 2000}, policies)
	if err != nil {
		t.Fatal(err)
	}
	// Grow bulk through its 4- then 8-slot backing arrays and leave it full
	// at eight so subsequent pushes wrap into freed slots rather than grow.
	for seq := uint64(1); seq <= 8; seq++ {
		mustEnqueue(t, q, "bulk", seq, 4) // 24 bytes each
	}
	if len(q.classes["bulk"].ring.slots) != 8 {
		t.Fatalf("test setup did not reach an 8-slot ring: len=%d", len(q.classes["bulk"].ring.slots))
	}
	// Drain three bulk heads; the head now points into the middle of the ring.
	for range 3 {
		head := q.classes["bulk"].ring.slots[q.classes["bulk"].ring.head].ID
		if _, err := q.Finish("bulk", head); err != nil {
			t.Fatal(err)
		}
	}
	mustEnqueue(t, q, "bulk", 9, 4)  // wraps into a freed slot
	mustEnqueue(t, q, "bulk", 10, 4) // wraps again
	bulk := q.classes["bulk"]
	if bulk.ring.head != 3 {
		t.Fatalf("ring head did not advance as expected: %d", bulk.ring.head)
	}

	// Five borrowable gamma packets bring the global count to twelve. Bulk
	// sorts before gamma, so the reserved voice arrival reclaims bulk's
	// wrapped tail even though gamma also holds borrowable packets.
	for seq := uint64(1); seq <= 5; seq++ {
		mustEnqueue(t, q, "gamma", seq, 3)
	}
	if q.Depth().Packets != 12 {
		t.Fatalf("setup depth: %+v", q.Depth())
	}
	wantTail := bulk.ring.at(bulk.ring.count - 1).ID
	verdict := mustEnqueue(t, q, "voice", 1, 5)
	if len(verdict.Reclaimed) != 1 || verdict.Reclaimed[0].Class != "bulk" ||
		verdict.Reclaimed[0].Slot.ID != wantTail {
		t.Fatalf("wrapped-tail reclaim: %+v", verdict)
	}
	// Eight originals minus three finished, plus two pushes minus one reclaim.
	expectedBulkBytes := 6 * 24
	if bulk.bytes != expectedBulkBytes {
		t.Fatalf("bulk byte accounting: got %d want %d", bulk.bytes, expectedBulkBytes)
	}
	if q.packets != bulk.ring.count+q.classes["gamma"].ring.count+1 {
		t.Fatalf("packet accounting global=%d", q.packets)
	}
	// Surviving FIFO order must be logical order, independent of ring layout.
	if got := ids(bulk); len(got) != 6 || got[0] != 4 || got[len(got)-1] != 9 {
		t.Fatalf("logical FIFO across wrapped ring: %v", got)
	}
}

func TestReservationReconfigureValidationAndToggle(t *testing.T) {
	q, err := New(Limits{Packets: 4, Bytes: 400}, reservationPolicies())
	if err != nil {
		t.Fatal(err)
	}
	bad := reservationPolicies()
	overLimit := &Limits{Packets: 99, Bytes: 10}
	bad["voice"] = Policy{Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropTail, Reserved: overLimit}
	if err := q.Reconfigure(Limits{Packets: 4, Bytes: 400}, bad); err == nil {
		t.Fatal("accepted reservation above class limits")
	}
	total := reservationPolicies()
	total["bulk"] = Policy{
		Limits:   Limits{Packets: 8, Bytes: 1000},
		Overflow: DropHead,
		Reserved: &Limits{Packets: 4, Bytes: 400},
	}
	if err := q.Reconfigure(Limits{Packets: 4, Bytes: 400}, total); err == nil {
		t.Fatal("accepted reservations exceeding global limits")
	}

	// Disabling every reservation restores plain policy behavior.
	plain := map[string]Policy{
		"voice": {Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropTail},
		"bulk":  {Limits: Limits{Packets: 8, Bytes: 1000}, Overflow: DropHead},
	}
	if err := q.Reconfigure(Limits{Packets: 2, Bytes: 1000}, plain); err != nil {
		t.Fatal(err)
	}
	if q.reservations {
		t.Fatal("reservation flag stayed enabled after all reservations removed")
	}
	mustEnqueue(t, q, "bulk", 1, 0)
	mustEnqueue(t, q, "bulk", 2, 0)
	if v := mustEnqueue(t, q, "voice", 1, 0); v.Reason != GlobalLimit || v.Reclaimed != nil {
		t.Fatalf("disabled reservation still reclaimed: %+v", v)
	}

	// Re-enabling on a later reload restores reclaim behavior.
	if err := q.Reconfigure(Limits{Packets: 2, Bytes: 1000}, reservationPolicies()); err != nil {
		t.Fatal(err)
	}
	if !q.reservations {
		t.Fatal("reservation flag did not re-enable")
	}
	if v := mustEnqueue(t, q, "voice", 1, 5); v.Reason != Admitted || len(v.Reclaimed) != 1 {
		t.Fatalf("re-enabled reservation: %+v", v)
	}
}

func TestSnapshotExposesReservationAndBorrowableDepth(t *testing.T) {
	q, err := New(Limits{Packets: 6, Bytes: 2000}, reservationPolicies())
	if err != nil {
		t.Fatal(err)
	}
	mustEnqueue(t, q, "voice", 1, 4) // 25 bytes, within reservation
	mustEnqueue(t, q, "voice", 2, 4)
	mustEnqueue(t, q, "voice", 3, 4) // one borrowable tail above the 2-packet reserve
	mustEnqueue(t, q, "bulk", 1, 4)  // 24 bytes, no reservation: all borrowable

	snapshot := q.Snapshot(time.Time{})
	byClass := map[string]ClassDepth{}
	for _, entry := range snapshot {
		byClass[entry.Class] = entry
	}
	voice := byClass["voice"]
	if voice.Reserved == nil || *voice.Reserved != (Depth{Packets: 2, Bytes: 100}) {
		t.Fatalf("voice reservation: %+v", voice.Reserved)
	}
	if voice.Borrowed != (Depth{Packets: 1, Bytes: 25}) || voice.Packets != 3 || voice.Bytes != 75 {
		t.Fatalf("voice borrowed depth: %+v", voice)
	}
	bulk := byClass["bulk"]
	if bulk.Reserved != nil {
		t.Fatalf("bulk should report no reservation: %+v", bulk.Reserved)
	}
	if bulk.Borrowed != (Depth{Packets: 1, Bytes: 24}) {
		t.Fatalf("bulk borrowable depth: %+v", bulk.Borrowed)
	}
}

func TestValidateReservation(t *testing.T) {
	limits := Limits{Packets: 4, Bytes: 400}
	if err := limits.ValidateReservation(nil); err != nil {
		t.Fatalf("nil reservation: %v", err)
	}
	if err := limits.ValidateReservation(&Limits{Packets: 4, Bytes: 400}); err != nil {
		t.Fatalf("equal-sized reservation: %v", err)
	}
	if err := limits.ValidateReservation(&Limits{Packets: 5, Bytes: 10}); err == nil {
		t.Fatal("accepted packet reservation above class limit")
	}
	if err := limits.ValidateReservation(&Limits{Packets: 1, Bytes: 401}); err == nil {
		t.Fatal("accepted byte reservation above class limit")
	}
	if err := limits.ValidateReservation(&Limits{Packets: 0, Bytes: 10}); err == nil {
		t.Fatal("accepted zero packet reservation")
	}
}

func equalIDs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
