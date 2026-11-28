package control_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

func baseline(t *testing.T) control.Config {
	t.Helper()
	config, err := control.LoadV1(filepath.Join("..", "configs", "v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func replacement(t *testing.T) control.Config {
	t.Helper()
	config, err := control.LoadV1(filepath.Join("..", "configs", "v1-slower.json"))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func packet(flow string, mark classify.Mark, sequence uint64) classify.PacketEnvelope {
	return classify.PacketEnvelope{Flow: flow, Mark: mark, Sequence: sequence, Body: []byte{1, 3, 5}}
}

func acceptInMemory(_ context.Context, packet classify.PacketEnvelope) link.LinkFeedback {
	return link.LinkFeedback{Status: link.Accepted, Bytes: packet.Size()}
}

// recordingSender keeps every datagram the engine attempted, in dispatch order.
type recordingSender struct {
	mu     sync.Mutex
	frames []classify.PacketEnvelope
	fail   int
}

func (s *recordingSender) Send(_ context.Context, packet classify.PacketEnvelope) link.LinkFeedback {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frames = append(s.frames, packet)
	if s.fail > 0 {
		s.fail--
		return link.LinkFeedback{Status: link.Retryable, Reason: "write-failed"}
	}
	return link.LinkFeedback{Status: link.Accepted, Bytes: packet.Size()}
}

func withClassDSCP(config control.Config, values map[string]uint8) control.Config {
	for i := range config.Classes {
		if dscp, ok := values[config.Classes[i].Name]; ok {
			config.Classes[i].DSCP = dscp
		}
	}
	return config
}

func TestDSCPSnapshottedAtEnqueueAcrossReloadAndRetry(t *testing.T) {
	start := time.Unix(7, 0)
	clock := pacer.NewManualClock(start)
	initial := withClassDSCP(baseline(t), map[string]uint8{"voice": 46, "bulk": 8})
	sender := &recordingSender{}
	engine, err := control.NewEngine(initial, clock, sender, control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}

	// Two classes backlog before the generation change: voice -> DSCP 46, bulk -> DSCP 8.
	voiceOld := add(t, engine, packet("voice-1", 1, 100))
	bulkOld := add(t, engine, packet("bulk-1", 1, 101))
	if voiceOld.Match.EgressDSCP != 46 || bulkOld.Match.EgressDSCP != 8 {
		t.Fatalf("admission did not snapshot class DSCP: %+v %+v", voiceOld.Match, bulkOld.Match)
	}

	// Reload changes only the marks. Existing backlog keeps its snapshot.
	next := withClassDSCP(replacement(t), map[string]uint8{"voice": 32, "bulk": 0})
	if generation, err := engine.Reload(next, 1); err != nil || generation != 2 {
		t.Fatalf("reload: %d %v", generation, err)
	}
	voiceNew := add(t, engine, packet("voice-2", 1, 102))
	bulkNew := add(t, engine, packet("bulk-2", 1, 103))
	if voiceNew.Match.Generation != 2 || voiceNew.Match.EgressDSCP != 32 ||
		bulkNew.Match.Class.Name != "bulk" || bulkNew.Match.EgressDSCP != 0 {
		t.Fatalf("new generation marks wrong: %+v %+v", voiceNew.Match, bulkNew.Match)
	}

	// Fail the first dispatch regardless of which class the scheduler picked,
	// then let its retry succeed after the retry delay.
	sender.fail = 1
	first := step(t, engine, control.Retried)
	if first.Feedback == nil || first.Feedback.Status != link.Retryable {
		t.Fatalf("expected a retryable failure, got %+v", first.Feedback)
	}
	if _, err := clock.Advance(initial.Scheduler.RetryDelay(1) + time.Millisecond); err != nil {
		t.Fatal(err)
	}

	// Drain all four queued datagrams. The scheduler interleaves classes, but
	// every datagram must carry the mark its class had at its enqueue time.
	for range 4 {
		step(t, engine, control.Sent)
	}

	// Expected per-sequence mark: generation-1 packets keep 46/8, generation-2
	// packets take the new 32 and the unmarked default 0.
	wantBySequence := map[uint64]uint8{100: 46, 101: 8, 102: 32, 103: 0}
	attempts := map[uint64]int{}
	for _, frame := range sender.frames {
		want, ok := wantBySequence[frame.Sequence]
		if !ok {
			t.Fatalf("unexpected dispatched sequence %d", frame.Sequence)
		}
		if frame.EgressDSCP != want {
			t.Errorf("sequence %d DSCP = %d, want %d", frame.Sequence, frame.EgressDSCP, want)
		}
		attempts[frame.Sequence]++
	}
	// Exactly one datagram was retried (two attempts); the other three once.
	if len(sender.frames) != 5 || len(attempts) != 4 {
		t.Fatalf("attempt tracking wrong: %v over %v frames", attempts, sender.frames)
	}
	retried := uint64(0)
	for sequence, n := range attempts {
		if n == 2 {
			retried = sequence
		} else if n != 1 {
			t.Fatalf("sequence %d attempted %d times", sequence, n)
		}
	}
	if retried == 0 {
		t.Fatalf("no retried datagram found: %v", attempts)
	}
	// Both attempts of the retried datagram carry its original enqueue mark.
	var marks []uint8
	for _, frame := range sender.frames {
		if frame.Sequence == retried {
			marks = append(marks, frame.EgressDSCP)
		}
	}
	if len(marks) != 2 || marks[0] != marks[1] {
		t.Fatalf("retry of sequence %d changed its mark: %v", retried, marks)
	}

	// Wire frames, byte accounting and shaping debits are untouched by marking.
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("accounting after marked dispatch: %v", err)
	}
	if snapshot.Totals.Sent.Packets != 4 || snapshot.Totals.Retries != 1 {
		t.Fatalf("unexpected traffic totals: %+v", snapshot.Totals)
	}
	for _, frame := range sender.frames {
		if frame.Size() == 0 {
			t.Fatal("marked frame lost its payload")
		}
	}
}

func TestReloadAllowsDSCPChangeButRejectsIdentityChangeWithBacklog(t *testing.T) {
	initial := withClassDSCP(baseline(t), map[string]uint8{"voice": 46})
	engine, err := control.NewEngine(initial, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	old := add(t, engine, packet("voice-1", 1, 1))

	// Changing only the DSCP while backlogged is allowed: the queued packet
	// keeps its snapshot and new admissions take the new mark.
	remarked := withClassDSCP(baseline(t), map[string]uint8{"voice": 8})
	if _, err := engine.Reload(remarked, 1); err != nil {
		t.Fatalf("DSCP-only change with backlog should reload: %v", err)
	}
	fresh := add(t, engine, packet("voice-2", 1, 2))
	if fresh.Match.EgressDSCP != 8 || old.Match.EgressDSCP != 46 {
		t.Fatalf("generation marks not isolated: old=%d new=%d", old.Match.EgressDSCP, fresh.Match.EgressDSCP)
	}

	// A structural identity change (the group) still conflicts with backlog.
	restructured := remarked
	for i := range restructured.Classes {
		if restructured.Classes[i].Name == "voice" {
			restructured.Classes[i].Group = "data"
		}
	}
	if _, err := engine.Reload(restructured, 2); !errors.Is(err, control.ErrBacklog) {
		t.Fatalf("group change with backlog should conflict, got %v", err)
	}
}

func add(t *testing.T, engine *control.Engine, packet classify.PacketEnvelope) control.Admission {
	t.Helper()
	result, err := engine.Admit(packet)
	if err != nil || result.Reason != queues.Admitted {
		t.Fatalf("admit: %+v %v", result, err)
	}
	return result
}

func step(t *testing.T, engine *control.Engine, expected control.Outcome) control.StepResult {
	t.Helper()
	result, err := engine.Step(context.Background())
	if err != nil || result.Outcome != expected {
		t.Fatalf("step wanted %s, got %+v %v", expected, result, err)
	}
	return result
}

func TestConfigV1RoundTripAndRejectedInput(t *testing.T) {
	initial := baseline(t)
	path := filepath.Join(t.TempDir(), "saved.json")
	if err := control.SaveV1(path, initial); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := control.LoadV1(path)
	if err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	if err := control.WriteV1(&second, decoded); err != nil || !bytes.Equal(first, second.Bytes()) {
		t.Fatalf("canonical round trip failed: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(string(first), "\"version\": 1", "\"version\": 2", 1),
		strings.Replace(string(first), "\"version\": 1", "\"version\": 1, \"version\": 1", 1),
		strings.Replace(string(first), "\"version\": 1", "\"Version\": 1", 1),
		strings.Replace(string(first), "\"burst_bytes\": 1220", "\"unrecognized\": 1220", 1),
		string(first) + "{}",
	} {
		if _, err := control.ReadV1(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted invalid configuration: %.80s", bad)
		}
	}
}

func TestReloadPreservesQueuedGenerationAndRetiresCounters(t *testing.T) {
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	initial := baseline(t)
	engine, err := control.NewEngine(initial, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	old := add(t, engine, packet("mixed", 14, 1))
	if old.Match.Class.Name != "bulk" {
		t.Fatalf("old class: %+v", old.Match)
	}
	next := replacement(t)
	next.GlobalQueue.Bytes = 1
	if _, err := engine.Reload(next, 1); !errors.Is(err, control.ErrBacklog) {
		t.Fatalf("expected backlog guard: %v", err)
	}
	if snapshot := engine.Snapshot(); snapshot.Generation != 1 || snapshot.Backlog.Packets != 1 {
		t.Fatalf("rejected reload changed state: %+v", snapshot)
	}
	if generation, err := engine.Reload(replacement(t), 1); err != nil || generation != 2 {
		t.Fatalf("reload result: %d %v", generation, err)
	}
	if _, err := engine.Reload(initial, 1); !errors.Is(err, control.ErrGeneration) {
		t.Fatalf("stale compare-and-swap accepted: %v", err)
	}
	fresh := add(t, engine, packet("mixed", 14, 2))
	if fresh.Match.Class.Name != "voice" || fresh.Match.Generation != 2 {
		t.Fatalf("new class: %+v", fresh.Match)
	}
	step(t, engine, control.Sent)
	step(t, engine, control.Sent)
	history := engine.History(0, 100)
	if first, second := history.Events[3], history.Events[4]; first.Kind != control.EventSend ||
		first.Generation != 1 || second.Generation != 2 {
		t.Fatalf("queued generation lost: %+v", history.Events)
	}

	final := replacement(t)
	for i, class := range final.Classes {
		if class.Name == "bulk" {
			final.Classes = append(final.Classes[:i], final.Classes[i+1:]...)
			break
		}
	}
	final.DefaultClass = "voice"
	if _, err := engine.Reload(final, 2); err != nil {
		t.Fatal(err)
	}
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil || snapshot.Retired.Sent.Packets != 1 {
		t.Fatalf("retired class accounting: %v %+v", err, snapshot.Retired)
	}
}

func TestBlockedAdmissionReclassifiesAfterReload(t *testing.T) {
	initial := baseline(t)
	for i := range initial.Classes {
		if initial.Classes[i].Name == "voice" {
			initial.Classes[i].Queue.Limits.Packets = 1
		}
	}
	engine, err := control.NewEngine(initial, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("voice", 14, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		admission control.Admission
		err       error
	}
	done := make(chan result, 1)
	go func() {
		admission, err := engine.Submit(ctx, packet("voice", 14, 2))
		done <- result{admission, err}
	}()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for engine.Snapshot().Waiting != 1 {
		select {
		case <-ctx.Done():
			t.Fatalf("second message failed to wait: %v", <-done)
		case <-ticker.C:
		}
	}
	initial.Rules = initial.Rules[:1]
	if _, err := engine.Reload(initial, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil || got.admission.Match.Generation != 2 || got.admission.Match.Class.Name != "bulk" {
			t.Fatalf("after wake: %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("reload did not wake waiting admission")
	}
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil || snapshot.Waiting != 0 || snapshot.Totals.Waited != 1 {
		t.Fatalf("waiter accounting: %v %+v", err, snapshot.Totals)
	}
}

func TestRealServiceAndIndependentCapture(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	probe, err := link.ListenUDP("127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer probe.Close()
	service, err := control.OpenService(baseline(t), control.ServiceOptions{
		Ingress: "127.0.0.1:0", HTTP: "127.0.0.1:0", Egress: probe.Addr(),
		WriteTimeout: 100 * time.Millisecond, DrainTimeout: time.Second,
	}, control.Hooks{})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	writer, err := link.DialUDP(service.Endpoints().Ingress, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	outbound := []classify.PacketEnvelope{packet("voice", 10, 1), packet("voice", 10, 2)}
	if _, err := link.Inject(ctx, writer, outbound, 0); err != nil {
		t.Fatal(err)
	}
	report, err := link.Capture(ctx, probe, link.CaptureOptions{Expected: 2, EventLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := control.Reconcile(service.Engine.History(0, 10), report)
	if err != nil || !verified.Equal() || verified.Matched.Packets != 2 {
		t.Fatalf("reconcile: %+v %v", verified, err)
	}
}

func TestRealServiceMarksDSCPPerClass(t *testing.T) {
	config := withClassDSCP(baseline(t), map[string]uint8{"voice": 46, "bulk": 8})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	probe, err := link.ListenUDP("127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer probe.Close()
	service, err := control.OpenService(config, control.ServiceOptions{
		Ingress: "127.0.0.1:0", HTTP: "127.0.0.1:0", Egress: probe.Addr(),
		WriteTimeout: 100 * time.Millisecond, DrainTimeout: time.Second,
	}, control.Hooks{})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	writer, err := link.DialUDP(service.Endpoints().Ingress, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	// Two voice datagrams (DSCP 46) and two default/bulk datagrams (DSCP 8),
	// interleaved at ingress. Neither flow prefix nor the packet mark selects
	// these classes via the wire frame; only the class config sets the mark.
	outbound := []classify.PacketEnvelope{
		packet("voice-a", 1, 1),
		packet("bulk-a", 1, 2),
		packet("voice-b", 1, 3),
		packet("bulk-b", 1, 4),
	}
	if _, err := link.Inject(ctx, writer, outbound, 0); err != nil {
		t.Fatal(err)
	}
	report, err := link.Capture(ctx, probe, link.CaptureOptions{Expected: 4, EventLimit: 4})
	if err != nil {
		t.Fatal(err)
	}
	wantByFlow := map[string]uint8{"voice-a": 46, "voice-b": 46, "bulk-a": 8, "bulk-b": 8}
	got := map[string]uint8{}
	for _, observation := range report.Events {
		got[observation.Flow] = observation.DSCP
	}
	if len(got) != 4 {
		t.Fatalf("observed %d distinct flows: %+v", len(got), report.Events)
	}
	for flow, want := range wantByFlow {
		if got[flow] != want {
			t.Errorf("flow %q DSCP = %d, want %d", flow, got[flow], want)
		}
	}
	// The wire frames still reconcile byte-for-byte; marking changes no frames
	// or shaper accounting.
	verified, err := control.Reconcile(service.Engine.History(0, 20), report)
	if err != nil || !verified.Equal() || verified.Matched.Packets != 4 {
		t.Fatalf("reconcile after marking: %+v %v", verified, err)
	}
}

func TestHTTPGenerationAndControls(t *testing.T) {
	config := baseline(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	handler := engine.Handler()
	call := func(method, target, content, generation, access string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(content))
		req.RemoteAddr = (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12000}).String()
		req.Host = "127.0.0.1:31322"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", generation)
		req.Header.Set("X-Fairlink-Control", access)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	response := call(http.MethodGet, "/v1/classify?flow=voice-x&mark=46", "", "", "")
	if response.Code != http.StatusOK || response.Header().Get("ETag") != "\"1\"" ||
		!strings.Contains(response.Body.String(), "\"signal\"") {
		t.Fatalf("classify: %d %s", response.Code, response.Body)
	}
	if call(http.MethodPost, "/v1/pause", "", "", "").Code != http.StatusForbidden {
		t.Fatal("mutation without opt-in header")
	}
	if call(http.MethodPost, "/v1/pause", "", "", "1").Code != http.StatusNoContent {
		t.Fatal("pause failed")
	}

	payload := new(bytes.Buffer)
	if err := control.WriteV1(payload, config); err != nil {
		t.Fatal(err)
	}
	response = call(http.MethodPut, "/v1/config", payload.String(), "\"1\"", "1")
	if response.Code != http.StatusOK || response.Header().Get("ETag") != "\"2\"" {
		t.Fatalf("reload status: %d %s", response.Code, response.Body)
	}
	if call(http.MethodPut, "/v1/config", payload.String(), "\"1\"", "1").Code != http.StatusPreconditionFailed {
		t.Fatal("stale HTTP generation accepted")
	}
	if call(http.MethodPost, "/v1/resume", "", "", "1").Code != http.StatusNoContent {
		t.Fatal("resume failed")
	}
}

func TestCheckpointWindowRoundTrip(t *testing.T) {
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(baseline(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := control.NewCheckpoint("local-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	input := packet("voice", 0, 1)
	add(t, engine, input)
	step(t, engine, control.Sent)
	if _, err := clock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	after, err := control.NewCheckpoint("local-run", engine.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "end.json")
	if err := control.SaveCheckpoint(path, after); err != nil {
		t.Fatal(err)
	}
	loaded, err := control.LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	window, err := control.Between(before, loaded)
	if err != nil || window.Traffic.Sent.Packets != 1 || window.BytesPerSecond != float64(input.Size()) {
		t.Fatalf("window: %+v %v", window, err)
	}
	if _, err := control.Between(after, before); err == nil {
		t.Fatal("accepted reversed measurements")
	}
}
