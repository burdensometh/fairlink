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

func TestPausedDeadlineExpiresWithoutSpendingSendQuota(t *testing.T) {
	initial := baseline(t)
	for i := range initial.Classes {
		if initial.Classes[i].Name == "voice" {
			initial.Classes[i].Queue.MaxResidencyMS = 1000
		}
	}
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(initial, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	old := add(t, engine, packet("voice", 14, 1))
	if err := engine.Pause(); err != nil {
		t.Fatal(err)
	}
	step(t, engine, control.Held)
	if _, err := clock.Advance(500 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	fresh := add(t, engine, packet("voice", 14, 2))
	if _, err := clock.Advance(600 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := engine.Resume(); err != nil {
		t.Fatal(err)
	}

	// The first processable instant retires only the overdue packet as its own
	// outcome, without a send.
	step(t, engine, control.Dropped)
	history := engine.History(0, 100)
	last := history.Events[history.Latest-1]
	if last.Kind != control.EventDrop || last.Reason != string(queues.ResidencyExpired) ||
		last.Packet == nil || last.Packet.QueueID != old.QueueID {
		t.Fatalf("overdue packet did not end with the residency reason: %+v", last)
	}
	if sent := engine.Snapshot().Totals.Sent; sent.Packets != 0 || sent.Bytes != 0 {
		t.Fatalf("expired packet consumed send accounting: %+v", sent)
	}

	// The newer packet in the same class is still eligible and is sent next.
	step(t, engine, control.Sent)
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if dropped := snapshot.Totals.Dropped[queues.ResidencyExpired]; dropped.Packets != 1 {
		t.Fatalf("expiry not counted in the network ledger: %+v", snapshot.Totals.Dropped)
	}
	if sent := snapshot.Totals.Sent; sent.Packets != 1 {
		t.Fatalf("fresh packet send accounting: %+v", sent)
	}
	sentEvent := engine.History(0, 100)
	sentLast := sentEvent.Events[sentEvent.Latest-1]
	if sentLast.Kind != control.EventSend || sentLast.Packet == nil || sentLast.Packet.QueueID != fresh.QueueID {
		t.Fatalf("newer packet was not the one sent: %+v", sentLast)
	}
}

func TestRetryBackoffDeadlineExpiresBeforeResend(t *testing.T) {
	initial := baseline(t)
	for i := range initial.Classes {
		if initial.Classes[i].Name == "bulk" {
			initial.Classes[i].Queue.MaxResidencyMS = 20
		}
	}
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	calls := 0
	retryOnce := func(_ context.Context, packet classify.PacketEnvelope) link.LinkFeedback {
		calls++
		if calls == 1 {
			return link.LinkFeedback{Status: link.Retryable, Reason: "write-timeout", At: clock.Now()}
		}
		return link.LinkFeedback{Status: link.Accepted, Bytes: packet.Size(), At: clock.Now()}
	}
	engine, err := control.NewEngine(initial, clock, link.SendFunc(retryOnce), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	admitted := add(t, engine, packet("mixed", 0, 1))
	if admitted.Match.Class.Name != "bulk" {
		t.Fatalf("unexpected class: %+v", admitted.Match)
	}
	step(t, engine, control.Retried)
	if _, err := clock.Advance(100 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	step(t, engine, control.Dropped)
	history := engine.History(0, 100)
	last := history.Events[history.Latest-1]
	if last.Kind != control.EventDrop || last.Reason != string(queues.ResidencyExpired) {
		t.Fatalf("overdue retry did not expire: %+v", last)
	}
	if calls != 1 {
		t.Fatalf("expired retry attempted a resend: %d transport calls", calls)
	}
	if err := engine.Snapshot().Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
}

func TestFullQueueAndExpiryUseSeparateLedgerReasons(t *testing.T) {
	initial := baseline(t)
	for i := range initial.Classes {
		if initial.Classes[i].Name == "voice" {
			initial.Classes[i].Queue.Limits.Packets = 1
			initial.Classes[i].Queue.Overflow = queues.DropTail
			initial.Classes[i].Queue.MaxResidencyMS = 1000
		}
	}
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(initial, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("voice", 14, 1))
	rejected, err := engine.Admit(packet("voice", 14, 2))
	if err != nil || rejected.Reason != queues.ClassLimit {
		t.Fatalf("full queue did not reject: %+v %v", rejected, err)
	}
	if _, err := clock.Advance(time.Second); err != nil {
		t.Fatal(err)
	}
	step(t, engine, control.Dropped)
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if full := snapshot.Totals.Dropped[queues.ClassLimit]; full.Packets != 1 {
		t.Fatalf("full-queue rejection not counted: %+v", snapshot.Totals.Dropped)
	}
	if expired := snapshot.Totals.Dropped[queues.ResidencyExpired]; expired.Packets != 1 {
		t.Fatalf("expiry not counted separately: %+v", snapshot.Totals.Dropped)
	}
	if len(snapshot.Totals.Dropped) != 2 {
		t.Fatalf("unexpected drop reasons: %+v", snapshot.Totals.Dropped)
	}
}

func TestResidencyConfigValidationAndCanonicalRoundTrip(t *testing.T) {
	config := baseline(t)
	for i := range config.Classes {
		if config.Classes[i].Name == "voice" {
			config.Classes[i].Queue.MaxResidencyMS = 250
		}
	}
	path := filepath.Join(t.TempDir(), "residency.json")
	if err := control.SaveV1(path, config); err != nil {
		t.Fatal(err)
	}
	loaded, err := control.LoadV1(path)
	if err != nil {
		t.Fatal(err)
	}
	voice := 0
	for i, class := range loaded.Classes {
		if class.Name == "voice" {
			voice = i
		}
	}
	if loaded.Classes[voice].Queue.MaxResidencyMS != 250 {
		t.Fatalf("residency limit did not round trip: %+v", loaded.Classes[voice].Queue)
	}
	for _, bad := range []int{-1, queues.MaxResidencyLimit + 1} {
		invalid := baseline(t)
		invalid.Classes[0].Queue.MaxResidencyMS = bad
		if err := invalid.Check(); err == nil {
			t.Errorf("accepted invalid residency %d", bad)
		}
	}
}

func TestReplayExpiresAcrossPausedManualClock(t *testing.T) {
	config := baseline(t)
	for i := range config.Classes {
		if config.Classes[i].Name == "voice" {
			config.Classes[i].Queue.MaxResidencyMS = 500
		}
	}
	start := time.Unix(1, 0)
	clock := pacer.NewManualClock(start)
	engine, err := control.NewEngine(config, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	scenario := control.Scenario{
		Version: 1,
		Start:   start,
		Actions: []control.Action{
			{Kind: control.ActionAdmit, First: 0, Count: 1},
			{Kind: control.ActionPause},
			{Kind: control.ActionAdvance, Millis: 3000},
			{Kind: control.ActionResume},
			{Kind: control.ActionPump, Budget: 10},
		},
	}
	report, err := control.Replay(context.Background(), engine, clock, scenario, []classify.PacketEnvelope{packet("voice", 14, 1)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Actions[4].Outcomes; got[control.Dropped] != 1 || got[control.Sent] != 0 {
		t.Fatalf("paused deadline was not retired on resume: %+v", got)
	}
	if report.Final.Backlog.Packets != 0 || report.Final.Totals.Sent.Packets != 0 ||
		report.Final.Totals.Dropped[queues.ResidencyExpired].Packets != 1 {
		t.Fatalf("manual-clock expiry accounting: backlog=%+v totals=%+v", report.Final.Backlog, report.Final.Totals)
	}
	if err := report.Final.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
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
