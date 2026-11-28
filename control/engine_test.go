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

func waitUntil(t *testing.T, engine *control.Engine, ready func(control.Snapshot) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ready(engine.Snapshot()) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("wait condition was never reached")
}

func singlePacketVoice(t *testing.T) control.Config {
	t.Helper()
	config := baseline(t)
	for i := range config.Classes {
		if config.Classes[i].Name == "voice" {
			config.Classes[i].Queue.Limits.Packets = 1
		}
	}
	return config
}

// A datagram that already decoded, classified, and blocked under
// backpressure must still be counted as received with its real bytes and
// class when shutdown wins the wakeup race. Its terminal reason is distinct
// from a wait timeout.
func TestShutdownAccountsWaitingAdmissionAsClosed(t *testing.T) {
	engine, err := control.NewEngine(singlePacketVoice(t), pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	first := packet("voice", 14, 1)
	second := packet("voice", 14, 2)
	add(t, engine, first)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		admission control.Admission
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		admission, err := engine.Submit(ctx, second)
		done <- outcome{admission, err}
	}()
	waitUntil(t, engine, func(s control.Snapshot) bool { return s.Waiting == 1 })

	engine.CloseAdmission()

	var got outcome
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("shutdown did not wake the waiting admission")
	}
	if !errors.Is(got.err, control.ErrAdmissionClosed) || got.admission.Reason != queues.AdmissionClosed {
		t.Fatalf("shutdown outcome: %+v %v", got.admission, got.err)
	}
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
	wantBytes := uint64(first.Size() + second.Size())
	if snapshot.Totals.Received != (control.Volume{Packets: 2, Bytes: wantBytes}) {
		t.Fatalf("received: %+v", snapshot.Totals.Received)
	}
	if closed := snapshot.Totals.Dropped[queues.AdmissionClosed]; closed != (control.Volume{Packets: 1, Bytes: uint64(second.Size())}) {
		t.Fatalf("shutdown drop: %+v", closed)
	}
	if expired, found := snapshot.Totals.Dropped[queues.BackpressureExpired]; found {
		t.Fatalf("shutdown reported as timeout: %+v", expired)
	}
	if snapshot.Totals.Waited != 1 || snapshot.Waiting != 0 || snapshot.Backlog.Packets != 1 {
		t.Fatalf("counters: waited %d waiting %d backlog %+v", snapshot.Totals.Waited, snapshot.Waiting, snapshot.Backlog)
	}
	classes := map[string]control.ClassMetrics{}
	for _, class := range snapshot.Classes {
		classes[class.Class] = class
	}
	if voice := classes["voice"]; voice.Lifetime.Received.Packets != 2 ||
		voice.Lifetime.Dropped[queues.AdmissionClosed].Packets != 1 {
		t.Fatalf("per-class accounting: %+v", voice.Lifetime)
	}
}

// A wait timeout is recorded separately from a shutdown termination even
// though both happen while the same datagram is blocked.
func TestBackpressureExpiryIsNotAdmissionClosed(t *testing.T) {
	engine, err := control.NewEngine(singlePacketVoice(t), pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	first := packet("voice", 14, 1)
	second := packet("voice", 14, 2)
	add(t, engine, first)

	ctx, cancel := context.WithCancel(context.Background())
	type outcome struct {
		admission control.Admission
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		admission, err := engine.Submit(ctx, second)
		done <- outcome{admission, err}
	}()
	waitUntil(t, engine, func(s control.Snapshot) bool { return s.Waiting == 1 })

	cancel()

	var got outcome
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled wait did not return")
	}
	if !errors.Is(got.err, context.Canceled) || got.admission.Reason != queues.BackpressureExpired {
		t.Fatalf("timeout outcome: %+v %v", got.admission, got.err)
	}
	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if expired := snapshot.Totals.Dropped[queues.BackpressureExpired]; expired.Packets != 1 {
		t.Fatalf("timeout drop: %+v", expired)
	}
	if closed, found := snapshot.Totals.Dropped[queues.AdmissionClosed]; found {
		t.Fatalf("timeout reported as shutdown: %+v", closed)
	}
	if snapshot.Totals.Received.Packets != 2 || snapshot.Totals.Waited != 1 {
		t.Fatalf("timeout counters: %+v", snapshot.Totals)
	}
}

// When dispatch frees queue space first, the waiting datagram joins the
// backlog once and the shutdown drain sends it exactly once.
func TestShutdownDrainsReleasedAdmissionOnce(t *testing.T) {
	engine, err := control.NewEngine(singlePacketVoice(t), pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	first := packet("voice", 14, 1)
	second := packet("voice", 14, 2)
	add(t, engine, first)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		admission control.Admission
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		admission, err := engine.Submit(ctx, second)
		done <- outcome{admission, err}
	}()
	waitUntil(t, engine, func(s control.Snapshot) bool { return s.Waiting == 1 })

	step(t, engine, control.Sent)
	waitUntil(t, engine, func(s control.Snapshot) bool { return s.Waiting == 0 && s.Backlog.Packets == 1 })

	var got outcome
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("released admission did not return")
	}
	if got.err != nil || got.admission.Reason != queues.Admitted {
		t.Fatalf("release outcome: %+v %v", got.admission, got.err)
	}

	engine.CloseAdmission()
	step(t, engine, control.Sent)

	snapshot := engine.Snapshot()
	if err := snapshot.Audit(); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if snapshot.Totals.Received.Packets != 2 || snapshot.Totals.Enqueued.Packets != 2 ||
		snapshot.Totals.Sent.Packets != 2 || snapshot.Backlog.Packets != 0 || len(snapshot.Totals.Dropped) != 0 {
		t.Fatalf("released admission accounting: %+v backlog %+v", snapshot.Totals, snapshot.Backlog)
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
