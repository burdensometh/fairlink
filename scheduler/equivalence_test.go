package scheduler

import (
	"fmt"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
)

// The reference below is a verbatim copy of the original full-probe DRR scan.
// It is kept only so the differential test can prove that the active-class
// scan picks the same packet, leaves the same deficit and cursor, produces the
// same wake time, and reports the same round counters. It shares every struct
// with the production scheduler and is driven through the same Settle path;
// only Choose/scan are duplicated as legacyChoose/legacyScan.

func (s *Scheduler) legacyChoose(queue QueueView, rate RateView, now time.Time) (*Selection, SchedulerRound, error) {
	s.rounds++
	round := SchedulerRound{Number: s.rounds, At: now}
	control, err := s.legacyScan(&s.control, queue, rate, &round)
	if err != nil {
		return nil, round, err
	}
	if size := control.size(); size > 0 && s.controlBytes+size <= s.options.ControlBurstBytes {
		return selectPacket(control.selected, round)
	}
	regular, err := s.legacyScan(&s.regular, queue, rate, &round)
	if err != nil {
		return nil, round, err
	}
	if regular.size() > 0 {
		return selectPacket(regular.selected, round)
	}
	return selectPacket(control.selected, round)
}

func (s *Scheduler) legacyScan(lane *lane, queue QueueView, rate RateView, round *SchedulerRound) (scanResult, error) {
	if len(lane.names) == 0 {
		return scanResult{}, nil
	}
	for range 1 + (classify.MaxPacketBytes+MinQuantum-1)/MinQuantum {
		moreCredit := false
		for range lane.names {
			name := lane.names[lane.cursor]
			state := s.classes[name]
			round.Visits++
			group := state.spec.FlowClass.Group
			slot, exists := queue.Peek(name)
			if !exists {
				round.Empty++
				state.idle()
				lane.clearGroupOwner(group, name)
				lane.advance()
				continue
			}
			if slot.RetryAt.After(round.At) {
				round.RetryBlocked++
				round.waitUntil(slot.RetryAt)
				lane.clearGroupOwner(group, name)
				lane.advance()
				continue
			}
			if lane.groupDeferred(queue, group, name, round.At) {
				round.GroupDeferred++
				lane.advance()
				continue
			}

			size := slot.Packet.Size()
			ready, err := rate.Check(group, name, size, round.At)
			if err != nil {
				return scanResult{}, fmt.Errorf("queue %s packet %d: %w", name, slot.ID, err)
			}
			if ready.Class.After(round.At) {
				lane.clearGroupOwner(group, name)
				round.PacingBlocked++
				round.waitUntil(ready.At())
				lane.advance()
				continue
			}

			if !state.credited {
				state.deficit += state.spec.Quantum
				state.credited = true
			}
			if size > state.deficit {
				state.credited = false
				moreCredit = true
				round.DeficitBlocked++
				lane.clearGroupOwner(group, name)
				lane.advance()
				continue
			}

			if ready.Group.After(round.At) {
				lane.groups[group] = name
				round.PacingBlocked++
				round.waitUntil(ready.At())
				lane.advance()
				continue
			}
			if ready.Root.After(round.At) {
				round.PacingBlocked++
				round.RootHeld++
				round.waitUntil(ready.Root)
				return scanResult{rootHeldBytes: size}, nil
			}
			lane.clearGroupOwner(group, name)
			return scanResult{selected: &Selection{Slot: slot, pick: state, lane: lane, round: round.Number}}, nil
		}
		if !moreCredit {
			break
		}
	}
	return scanResult{}, nil
}

// world drives one independent scheduler+queue+ledger universe through a
// scripted workload, finalizing each choice the way Engine.finalize does.
type world struct {
	name    string
	legacy  bool
	sched   *Scheduler
	q       *queues.Store
	ledger  *pacer.TokenLedger
	classes map[string]classify.FlowClass
	opts    Options
	seq     uint64
}

// newWorld builds a world. When classRate or groupRate is non-zero it is used
// for every class or group, which lets a test drive the class- and group-level
// pacing paths; otherwise buckets are effectively unlimited.
func newWorld(t *testing.T, name string, legacy bool, classes []Class, opts Options, root pacer.Spec, start time.Time, classRate, groupRate pacer.Spec) *world {
	t.Helper()
	if classRate.BytesPerSecond == 0 {
		classRate = pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	}
	if groupRate.BytesPerSecond == 0 {
		groupRate = pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	}
	policies := make(map[string]queues.Policy, len(classes))
	budgets := make(map[string]pacer.ClassBudget, len(classes))
	groups := make(map[string]pacer.Spec)
	byName := make(map[string]classify.FlowClass, len(classes))
	for _, class := range classes {
		route := class.FlowClass
		byName[route.Name] = route
		policies[route.Name] = queues.Policy{Limits: queues.Limits{Packets: 4096, Bytes: 8 << 20}, Overflow: queues.DropTail}
		budgets[route.Name] = pacer.ClassBudget{Group: route.Group, Spec: classRate}
		groups[route.Group] = groupRate
	}
	q, err := queues.New(queues.Limits{Packets: queues.MaxPackets, Bytes: queues.MaxBytes}, policies)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := pacer.New(pacer.Topology{Root: root, Groups: groups, Classes: budgets}, start)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(classes, opts)
	if err != nil {
		t.Fatal(err)
	}
	return &world{name: name, legacy: legacy, sched: s, q: q, ledger: ledger, classes: byName, opts: opts}
}

func (w *world) enqueue(t *testing.T, name string, size int, now time.Time) {
	t.Helper()
	w.seq++
	flow := "f"
	packet := classify.PacketEnvelope{Flow: flow, Sequence: w.seq, Body: make([]byte, size-classify.HeaderBytes-len(flow))}
	verdict, err := w.q.Enqueue(packet, classify.Match{Class: w.classes[name], Generation: 1}, now)
	if err != nil || verdict.Reason != queues.Admitted {
		t.Fatalf("%s enqueue %s: %+v %v", w.name, name, verdict, err)
	}
}

// step chooses once and finalizes, returning the round and a canonical line
// describing the selected packet (or its absence). failNext maps a class name
// to the number of upcoming attempts that should report a retryable failure.
func (w *world) step(t *testing.T, now time.Time, failNext map[string]int) (SchedulerRound, string) {
	t.Helper()
	var sel *Selection
	var round SchedulerRound
	var err error
	if w.legacy {
		sel, round, err = w.sched.legacyChoose(w.q, w.ledger, now)
	} else {
		sel, round, err = w.sched.Choose(w.q, w.ledger, now)
	}
	if err != nil {
		t.Fatalf("%s choose: %v", w.name, err)
	}
	if sel == nil {
		return round, roundDigest(nil, round)
	}
	class := sel.Slot.Match.Class
	size := sel.Slot.Packet.Size()
	ticket, _, rerr := w.ledger.Reserve(class.Group, class.Name, size, now)
	if rerr != nil || ticket == nil {
		t.Fatalf("%s reserve: %v", w.name, rerr)
	}
	attempts := sel.Slot.Attempts + 1
	retryable := failNext[class.Name] > 0
	accepted := !retryable
	if serr := w.ledger.Settle(ticket, accepted); serr != nil {
		t.Fatalf("%s ledger settle: %v", w.name, serr)
	}
	switch {
	case accepted:
		if _, ferr := w.q.Finish(class.Name, sel.Slot.ID); ferr != nil {
			t.Fatalf("%s finish: %v", w.name, ferr)
		}
		if serr := w.sched.Settle(sel, true, w.q.Pending(class.Name)); serr != nil {
			t.Fatalf("%s settle: %v", w.name, serr)
		}
	case attempts <= w.opts.RetryLimit:
		retryAt := now.Add(w.opts.RetryDelay(attempts))
		if _, rerr := w.q.Retry(class.Name, sel.Slot.ID, retryAt); rerr != nil {
			t.Fatalf("%s retry: %v", w.name, rerr)
		}
		failNext[class.Name]--
		if serr := w.sched.Settle(sel, false, true); serr != nil {
			t.Fatalf("%s settle: %v", w.name, serr)
		}
	default:
		if _, ferr := w.q.Finish(class.Name, sel.Slot.ID); ferr != nil {
			t.Fatalf("%s drop finish: %v", w.name, ferr)
		}
		failNext[class.Name]--
		if serr := w.sched.Settle(sel, false, w.q.Pending(class.Name)); serr != nil {
			t.Fatalf("%s settle: %v", w.name, serr)
		}
	}
	return round, roundDigest(sel, round)
}

func roundDigest(sel *Selection, round SchedulerRound) string {
	class, id, size := "", uint64(0), 0
	if sel != nil {
		class = sel.Slot.Match.Class.Name
		id = sel.Slot.ID
		size = sel.Slot.Packet.Size()
	}
	return fmt.Sprintf(
		"n=%d at=%d wake=%d vis=%d empty=%d pace=%d root=%d grp=%d retry=%d deficit=%d sel=%s/%d/%d",
		round.Number, round.At.UnixNano(), round.WakeAt.UnixNano(), round.Visits, round.Empty,
		round.PacingBlocked, round.RootHeld, round.GroupDeferred, round.RetryBlocked,
		round.DeficitBlocked, class, id, size,
	)
}

func stateDigest(state State) string {
	out := fmt.Sprintf("rounds=%d ctl=%d nextR=%s nextC=%s", state.Rounds, state.ControlBytes, state.NextRegular, state.NextControl)
	for _, fairness := range state.Classes {
		out += fmt.Sprintf(" |%s q=%d d=%d c=%t", fairness.Class, fairness.Quantum, fairness.Deficit, fairness.Credited)
	}
	for _, held := range state.HeldGroups {
		out += fmt.Sprintf(" |held %s/%s/%s", held.Group, held.Class, held.Priority)
	}
	return out
}

func TestActiveScanMatchesFullProbe(t *testing.T) {
	start := time.Unix(1700000000, 0)
	opts := options
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}

	classes := []Class{
		{FlowClass: classify.FlowClass{Name: "bulk", Group: "data", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "voice", Group: "latency", Priority: classify.Regular}, Quantum: 200},
		{FlowClass: classify.FlowClass{Name: "signal", Group: "latency", Priority: classify.Control}, Quantum: 96},
		{FlowClass: classify.FlowClass{Name: "probe", Group: "data", Priority: classify.Control}, Quantum: 64},
		{FlowClass: classify.FlowClass{Name: "idle-a", Group: "data", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "idle-b", Group: "latency", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "idle-c", Group: "latency", Priority: classify.Control}, Quantum: 128},
	}
	prod := newWorld(t, "prod", false, classes, opts, root, start, pacer.Spec{}, pacer.Spec{})
	ref := newWorld(t, "ref", true, classes, opts, root, start, pacer.Spec{}, pacer.Spec{})

	for range 5 {
		prod.enqueue(t, "bulk", 90, start)
		ref.enqueue(t, "bulk", 90, start)
	}
	for range 3 {
		prod.enqueue(t, "voice", 210, start)
		ref.enqueue(t, "voice", 210, start)
	}
	for range 2 {
		prod.enqueue(t, "signal", 120, start)
		ref.enqueue(t, "signal", 120, start)
	}

	now := start
	failProd := map[string]int{"voice": 2}
	failRef := map[string]int{"voice": 2}
	// A tiny deterministic LCG spreads enqueues, retry injections, and
	// drain-to-empty phases across the run so every path is compared.
	rng := uint64(0x9e3779b97f4a7c15)
	next := func(limit uint64) uint64 {
		rng = rng*6364136223846793005 + 1442695040888963407
		return (rng >> 33) % limit
	}
	pool := []string{"bulk", "voice", "signal", "probe", "idle-a", "idle-b", "idle-c"}
	for round := 0; round < 5000; round++ {
		now = now.Add(time.Duration(20+next(400)) * time.Millisecond)
		// Occasionally make the very next attempt of a random class fail, so
		// retry and drop paths coexist with clean sends.
		if next(7) == 0 {
			name := pool[next(uint64(len(pool)))]
			count := int(1 + next(3))
			failProd[name] = count
			failRef[name] = count
		}
		_, dp := prod.step(t, now, failProd)
		_, dr := ref.step(t, now, failRef)
		if dp != dr {
			t.Fatalf("round %d digest diverged:\n prod %s\n ref  %s", round, dp, dr)
		}
		if round%53 == 0 {
			if sp, sr := stateDigest(prod.sched.Snapshot()), stateDigest(ref.sched.Snapshot()); sp != sr {
				t.Fatalf("round %d scheduler state diverged:\n prod %s\n ref  %s", round, sp, sr)
			}
			if qp, qr := prod.q.Depth(), ref.q.Depth(); qp != qr {
				t.Fatalf("round %d queue depth diverged: prod %+v ref %+v", round, qp, qr)
			}
		}
		// Enqueue a burst into a handful of randomly chosen classes. Some
		// rounds add nothing, letting queues drain so empty rounds occur.
		for range next(4) {
			name := pool[next(uint64(len(pool)))]
			size := 40 + int(next(400))
			prod.enqueue(t, name, size, now)
			ref.enqueue(t, name, size, now)
		}
	}
}

// TestActiveScanMatchesFullProbeReload crosses configuration changes so the
// carried deficits, the cursor relocation, and class removal are compared.
func TestActiveScanMatchesFullProbeReload(t *testing.T) {
	start := time.Unix(1700000000, 0)
	opts := options
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}
	mk := func() []Class {
		return []Class{
			{FlowClass: classify.FlowClass{Name: "alpha", Group: "g1", Priority: classify.Regular}, Quantum: 128},
			{FlowClass: classify.FlowClass{Name: "beta", Group: "g1", Priority: classify.Regular}, Quantum: 192},
			{FlowClass: classify.FlowClass{Name: "gamma", Group: "g2", Priority: classify.Regular}, Quantum: 96},
			{FlowClass: classify.FlowClass{Name: "ctrl", Group: "g1", Priority: classify.Control}, Quantum: 128},
		}
	}
	prod := newWorld(t, "prod", false, mk(), opts, root, start, pacer.Spec{}, pacer.Spec{})
	ref := newWorld(t, "ref", true, mk(), opts, root, start, pacer.Spec{}, pacer.Spec{})
	byName := make(map[string]classify.FlowClass)
	for _, c := range mk() {
		byName[c.FlowClass.Name] = c.FlowClass
	}
	prod.classes, ref.classes = byName, byName

	enq := func(name string) {
		prod.enqueue(t, name, 110, start)
		ref.enqueue(t, name, 110, start)
	}
	for range 4 {
		enq("alpha")
		enq("beta")
		enq("gamma")
	}
	now := start
	failProd := map[string]int{}
	failRef := map[string]int{}
	for round := 0; round < 120; round++ {
		now = now.Add(120 * time.Millisecond)
		_, dp := prod.step(t, now, failProd)
		_, dr := ref.step(t, now, failRef)
		if dp != dr {
			t.Fatalf("pre-reload round %d diverged:\n prod %s\n ref  %s", round, dp, dr)
		}
		enq("alpha")
	}
	// Reload: change quanta, drop gamma (empty now? drain any backlog first),
	// and add a new class. Require gamma empty for a clean reload like the
	// engine's backlog guard.
	for prod.q.Pending("gamma") || ref.q.Pending("gamma") {
		now = now.Add(120 * time.Millisecond)
		_, dp := prod.step(t, now, failProd)
		_, dr := ref.step(t, now, failRef)
		if dp != dr {
			t.Fatalf("drain-gamma round diverged:\n prod %s\n ref %s", dp, dr)
		}
	}
	nextClasses := []Class{
		{FlowClass: classify.FlowClass{Name: "alpha", Group: "g1", Priority: classify.Regular}, Quantum: 256},
		{FlowClass: classify.FlowClass{Name: "beta", Group: "g1", Priority: classify.Regular}, Quantum: 160},
		{FlowClass: classify.FlowClass{Name: "delta", Group: "g2", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "ctrl", Group: "g1", Priority: classify.Control}, Quantum: 128},
	}
	nextPolicies := make(map[string]queues.Policy, len(nextClasses))
	nextBudgets := make(map[string]pacer.ClassBudget, len(nextClasses))
	nextGroups := make(map[string]pacer.Spec)
	for _, class := range nextClasses {
		route := class.FlowClass
		nextPolicies[route.Name] = queues.Policy{Limits: queues.Limits{Packets: 4096, Bytes: 8 << 20}, Overflow: queues.DropTail}
		budget := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
		nextBudgets[route.Name] = pacer.ClassBudget{Group: route.Group, Spec: budget}
		nextGroups[route.Group] = budget
	}
	for _, w := range []*world{prod, ref} {
		if err := w.q.Reconfigure(queues.Limits{Packets: queues.MaxPackets, Bytes: queues.MaxBytes}, nextPolicies); err != nil {
			t.Fatalf("%s queue reconfig: %v", w.name, err)
		}
		ledger, err := w.ledger.Reconfigured(pacer.Topology{Root: root, Groups: nextGroups, Classes: nextBudgets}, now)
		if err != nil {
			t.Fatalf("%s ledger reconfig: %v", w.name, err)
		}
		w.ledger = ledger
	}
	prodNext, err := prod.sched.Reconfigured(nextClasses, opts)
	if err != nil {
		t.Fatal(err)
	}
	prod.sched = prodNext
	refNext, err := ref.sched.Reconfigured(nextClasses, opts)
	if err != nil {
		t.Fatal(err)
	}
	ref.sched = refNext
	for _, c := range nextClasses {
		prod.classes[c.FlowClass.Name] = c.FlowClass
		ref.classes[c.FlowClass.Name] = c.FlowClass
	}
	for range 3 {
		enq("alpha")
		enq("delta")
		enq("ctrl")
	}
	for round := 0; round < 160; round++ {
		now = now.Add(120 * time.Millisecond)
		_, dp := prod.step(t, now, failProd)
		_, dr := ref.step(t, now, failRef)
		if dp != dr {
			t.Fatalf("post-reload round %d diverged:\n prod %s\n ref  %s", round, dp, dr)
		}
		if round%20 == 0 {
			if sp, sr := stateDigest(prod.sched.Snapshot()), stateDigest(ref.sched.Snapshot()); sp != sr {
				t.Fatalf("post-reload round %d state diverged:\n prod %s\n ref  %s", round, sp, sr)
			}
		}
		switch {
		case round%4 == 0:
			enq("beta")
		case round%7 == 0:
			enq("delta")
		}
	}
}

// TestActiveScanMatchesFullProbePaced throttles the pacing buckets so the scan
// exercises class pacing, group ownership/deferral, and root-held waits. The
// active-class walk prunes empty group owners up front; these scenarios prove
// that pruning yields the same choices, deficits, cursors, wake times, and
// counters as clearing them during the positional walk. Each scenario makes a
// different bucket the bottleneck so the divergence-prone branch actually
// fires, and asserts that it did.
func TestActiveScanMatchesFullProbePaced(t *testing.T) {
	start := time.Unix(1700000000, 0)
	opts := options
	classes := []Class{
		{FlowClass: classify.FlowClass{Name: "a", Group: "g1", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "b", Group: "g1", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "c", Group: "g1", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "d", Group: "g2", Priority: classify.Regular}, Quantum: 128},
		{FlowClass: classify.FlowClass{Name: "e", Group: "g2", Priority: classify.Regular}, Quantum: 128},
	}
	type scenario struct {
		name      string
		root      pacer.Spec
		classRate pacer.Spec
		groupRate pacer.Spec
		// want names a counter that must be non-zero after the run.
		want string
	}
	unlimited := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 1 << 20}
	scenarios := []scenario{
		{
			// Group is the tightest bucket: classes pace freely and root never
			// binds, so a group turn is held and the next same-group class is
			// deferred.
			name: "group", root: unlimited,
			classRate: pacer.Spec{BytesPerSecond: 1_000_000, BurstBytes: 1220},
			groupRate: pacer.Spec{BytesPerSecond: 500, BurstBytes: 900, DebtBytes: 100},
			want:      "group_deferred",
		},
		{
			// Root is the tightest bucket: class and group pass, then the scan
			// stops with the head retained for the shared root.
			name: "root", root: pacer.Spec{BytesPerSecond: 500, BurstBytes: 900, DebtBytes: 100},
			classRate: pacer.Spec{BytesPerSecond: 1_000_000, BurstBytes: 1220},
			groupRate: unlimited,
			want:      "root_held",
		},
		{
			// Class buckets are tight while root and group stay generous. Each
			// 300-byte frame nearly exhausts the class burst plus debt, so the
			// next head of that class is paced until credit refills.
			name: "class", root: unlimited,
			classRate: pacer.Spec{BytesPerSecond: 100, BurstBytes: 300, DebtBytes: 100},
			groupRate: unlimited,
			want:      "pacing_blocked",
		},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			prod := newWorld(t, "prod", false, classes, opts, sc.root, start, sc.classRate, sc.groupRate)
			ref := newWorld(t, "ref", true, classes, opts, sc.root, start, sc.classRate, sc.groupRate)
			now := start
			for _, name := range []string{"a", "b", "c", "d", "e"} {
				for range 3 {
					prod.enqueue(t, name, 300, now)
					ref.enqueue(t, name, 300, now)
				}
			}
			failProd := map[string]int{}
			failRef := map[string]int{}
			var coverage struct{ pacing, root, group, deficit uint64 }
			for round := 0; round < 3000; round++ {
				now = now.Add(150 * time.Millisecond)
				pr, dp := prod.step(t, now, failProd)
				_, dr := ref.step(t, now, failRef)
				if dp != dr {
					t.Fatalf("%s round %d diverged:\n prod %s\n ref  %s", sc.name, round, dp, dr)
				}
				coverage.pacing += uint64(pr.PacingBlocked)
				coverage.root += uint64(pr.RootHeld)
				coverage.group += uint64(pr.GroupDeferred)
				coverage.deficit += uint64(pr.DeficitBlocked)
				if round%40 == 0 {
					if sp, sr := stateDigest(prod.sched.Snapshot()), stateDigest(ref.sched.Snapshot()); sp != sr {
						t.Fatalf("%s round %d state diverged:\n prod %s\n ref  %s", sc.name, round, sp, sr)
					}
				}
				if round%5 == 0 {
					name := []string{"a", "b", "c", "d", "e"}[round/5%5]
					prod.enqueue(t, name, 300, now)
					ref.enqueue(t, name, 300, now)
				}
			}
			counters := map[string]uint64{
				"pacing_blocked":  coverage.pacing,
				"root_held":       coverage.root,
				"group_deferred":  coverage.group,
				"deficit_blocked": coverage.deficit,
			}
			if counters[sc.want] == 0 {
				t.Fatalf("%s scenario never exercised %s (pacing=%d root=%d group=%d deficit=%d)",
					sc.name, sc.want, coverage.pacing, coverage.root, coverage.group, coverage.deficit)
			}
			t.Logf("%s coverage: pacing=%d root=%d group=%d deficit=%d",
				sc.name, coverage.pacing, coverage.root, coverage.group, coverage.deficit)
		})
	}
}

// TestEmptyClassesAreIdleInvariant checks the property that makes skipping
// empty classes safe: whenever a class queue is empty at Choose time, its
// deficit is zero and it is not credited. If that ever failed, the active-only
// scan would differ from the full scan, which resets such state on visit.
func TestEmptyClassesAreIdleInvariant(t *testing.T) {
	start := time.Unix(1700000000, 0)
	opts := options
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}
	classes := []Class{
		classWith("a", classify.Regular, 128),
		classWith("b", classify.Regular, 96),
		classWith("c", classify.Control, 128),
	}
	w := newWorld(t, "w", false, classes, opts, root, start, pacer.Spec{}, pacer.Spec{})
	fail := map[string]int{}
	now := start
	names := []string{"a", "b", "c"}
	sizes := []int{90, 60, 200}
	for round := 0; round < 4000; round++ {
		now = now.Add(time.Duration(30+round%170) * time.Millisecond)
		if round%3 == 0 {
			name := names[round/3%len(names)]
			w.enqueue(t, name, sizes[round%len(sizes)], now)
		}
		if _, _, err := w.sched.Choose(w.q, w.ledger, now); err != nil {
			t.Fatal(err)
		}
		// Inspect freshly computed state: any empty queue must be idle.
		for name := range w.classes {
			if !w.q.Pending(name) {
				state := w.sched.classes[name]
				if state.deficit != 0 || state.credited {
					t.Fatalf("round %d: empty class %q has deficit=%d credited=%t",
						round, name, state.deficit, state.credited)
				}
			}
		}
		// Do not always settle: Choose alone must not violate the invariant
		// (it can leave a credited non-empty class, which is fine).
		_ = fail
	}
}

// TestOwnerBecomesEmptyMidRun exercises a group whose turn-owner class drains
// while another class in the same group still has traffic. The full scan would
// release ownership when its walk reaches the now-empty owner; the active scan
// must leave HeldGroups identical, whether the release happens via the lazy
// groupDeferred path or the span-precise clear. Both worlds are compared each
// round, and the scheduler snapshots (including HeldGroups) are compared too.
func TestOwnerBecomesEmptyMidRun(t *testing.T) {
	start := time.Unix(1700000000, 0)
	opts := options
	// Group is the bottleneck so ownership is set, then the owner drains.
	root := pacer.Spec{BytesPerSecond: 1_000_000_000, BurstBytes: 2 << 20}
	classRate := pacer.Spec{BytesPerSecond: 1_000_000, BurstBytes: 1220}
	groupRate := pacer.Spec{BytesPerSecond: 500, BurstBytes: 900, DebtBytes: 100}
	classes := []Class{
		classWith("owner", classify.Regular, 128),
		classWith("peer1", classify.Regular, 128),
		classWith("peer2", classify.Regular, 128),
	}
	// Put everything in one group so they contend for one group turn.
	for i := range classes {
		classes[i].FlowClass.Group = "shared"
	}
	prod := newWorld(t, "prod", false, classes, opts, root, start, classRate, groupRate)
	ref := newWorld(t, "ref", true, classes, opts, root, start, classRate, groupRate)
	now := start
	// Give the owner a single packet, peers several, so the owner drains first.
	prod.enqueue(t, "owner", 300, now)
	ref.enqueue(t, "owner", 300, now)
	for range 6 {
		prod.enqueue(t, "peer1", 300, now)
		ref.enqueue(t, "peer1", 300, now)
		prod.enqueue(t, "peer2", 300, now)
		ref.enqueue(t, "peer2", 300, now)
	}
	failProd := map[string]int{}
	failRef := map[string]int{}
	sawHeld := false
	for round := 0; round < 600; round++ {
		now = now.Add(120 * time.Millisecond)
		_, dp := prod.step(t, now, failProd)
		_, dr := ref.step(t, now, failRef)
		if dp != dr {
			t.Fatalf("round %d diverged:\n prod %s\n ref  %s", round, dp, dr)
		}
		if sp, sr := stateDigest(prod.sched.Snapshot()), stateDigest(ref.sched.Snapshot()); sp != sr {
			t.Fatalf("round %d state (incl. HeldGroups) diverged:\n prod %s\n ref  %s", round, sp, sr)
		}
		if len(prod.sched.Snapshot().HeldGroups) != 0 {
			sawHeld = true
		}
		if !prod.q.Pending("owner") && !prod.q.Pending("peer1") && !prod.q.Pending("peer2") {
			// Fully drained; stop.
			break
		}
	}
	if !sawHeld {
		t.Fatal("scenario never held a group turn")
	}
}
