package control_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
)

func withoutClass(t *testing.T, config control.Config, name string) control.Config {
	t.Helper()
	kept := config.Classes[:0]
	for _, class := range config.Classes {
		if class.Name != name {
			kept = append(kept, class)
		}
	}
	config.Classes = kept
	return config
}

func preflightKinds(t *testing.T, report control.Preflight) map[control.ConflictKind]control.PreflightConflict {
	t.Helper()
	if report.Committable || report.Error != "" || len(report.Conflicts) == 0 {
		t.Fatalf("preflight should report conflicts: %+v", report)
	}
	kinds := make(map[control.ConflictKind]control.PreflightConflict, len(report.Conflicts))
	for _, conflict := range report.Conflicts {
		kinds[conflict.Kind] = conflict
	}
	return kinds
}

func TestPreflightIsReadOnly(t *testing.T) {
	clock := pacer.NewManualClock(time.Unix(1, 0))
	engine, err := control.NewEngine(baseline(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("voice", 10, 1))
	add(t, engine, packet("other", 0, 2))

	before := engine.Snapshot()
	historyBefore := engine.History(0, control.EventCapacity)

	capped := baseline(t)
	capped.GlobalQueue.Bytes = 1
	if report := engine.Preflight(capped, 1); report.Committable || len(report.Conflicts) == 0 {
		t.Fatalf("capped preflight: %+v", report)
	}
	if report := engine.Preflight(replacement(t), 1); !report.Committable {
		t.Fatalf("valid preflight: %+v", report)
	}
	if report := engine.Preflight(replacement(t), 9); report.Committable || report.Error == "" {
		t.Fatalf("stale preflight: %+v", report)
	}

	// Neither the verdicts nor the stale guard may move the event cursor, the
	// token ledger, the queues, or any other engine state.
	if after := engine.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("preflight changed state:\nbefore %+v\nafter %+v", before, after)
	}
	if historyAfter := engine.History(0, control.EventCapacity); !reflect.DeepEqual(historyBefore, historyAfter) {
		t.Fatal("preflight changed the event history")
	}
}

func TestPreflightJudgesBacklogCategories(t *testing.T) {
	clock := pacer.NewManualClock(time.Unix(1, 0))
	engine, err := control.NewEngine(baseline(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	add(t, engine, packet("voice", 10, 1))
	add(t, engine, packet("other", 0, 2))

	// New caps below the queued depth, at global and class scope.
	capped := baseline(t)
	capped.GlobalQueue.Bytes = 30
	kinds := preflightKinds(t, engine.Preflight(capped, 1))
	global, found := kinds[control.ConflictLimits]
	if !found || global.Class != "" || !strings.Contains(global.Details, "global") {
		t.Fatalf("global limits conflict: %+v", kinds)
	}
	capped = baseline(t)
	for i := range capped.Classes {
		if capped.Classes[i].Name == "bulk" {
			capped.Classes[i].Queue.Limits.Bytes = 10
		}
	}
	kinds = preflightKinds(t, engine.Preflight(capped, 1))
	class, found := kinds[control.ConflictLimits]
	if !found || class.Class != "bulk" || !strings.Contains(class.Details, "\"bulk\"") {
		t.Fatalf("class limits conflict: %+v", kinds)
	}

	// A deleted class with queued data.
	removed := withoutClass(t, baseline(t), "bulk")
	removed.DefaultClass = "voice"
	kinds = preflightKinds(t, engine.Preflight(removed, 1))
	removal, found := kinds[control.ConflictRemoveClass]
	if !found || removal.Class != "bulk" || !strings.Contains(removal.Details, "cannot remove queue \"bulk\"") {
		t.Fatalf("removal conflict: %+v", kinds)
	}

	// A regrouped class with queued data.
	regrouped := baseline(t)
	for i := range regrouped.Classes {
		if regrouped.Classes[i].Name == "bulk" {
			regrouped.Classes[i].Group = "latency"
		}
	}
	kinds = preflightKinds(t, engine.Preflight(regrouped, 1))
	regroup, found := kinds[control.ConflictRegroup]
	if !found || regroup.Class != "bulk" || !strings.Contains(regroup.Details, "cannot change group or priority") {
		t.Fatalf("regroup conflict: %+v", kinds)
	}

	// Independent conflicts are reported together.
	both := withoutClass(t, baseline(t), "bulk")
	both.DefaultClass = "voice"
	both.GlobalQueue.Bytes = 1
	if report := engine.Preflight(both, 1); len(report.Conflicts) != 2 {
		t.Fatalf("combined preflight: %+v", report)
	}

	// A clean candidate reports the validation version it was judged against.
	report := engine.Preflight(replacement(t), 1)
	if !report.Committable || report.Generation != 1 || report.EventCursor != 2 ||
		report.Backlog != (queues.Depth{Packets: 2, Bytes: 48}) || report.Error != "" {
		t.Fatalf("clean preflight: %+v", report)
	}

	// A stale expected generation cannot commit.
	if report := engine.Preflight(replacement(t), 2); report.Committable ||
		!strings.Contains(report.Error, "generation") {
		t.Fatalf("stale generation: %+v", report)
	}
}

func TestPreflightThenConflictingCommitPreservesState(t *testing.T) {
	clock := pacer.NewManualClock(time.Unix(1, 0))
	engine, err := control.NewEngine(baseline(t), clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	candidate := withoutClass(t, baseline(t), "bulk")
	candidate.DefaultClass = "voice"

	// The preflight approves while the backlog conditions allow removal.
	report := engine.Preflight(candidate, 1)
	if !report.Committable || report.EventCursor != 0 {
		t.Fatalf("preflight: %+v", report)
	}

	// Backlog conditions change: a packet joins the class being removed.
	add(t, engine, packet("other", 0, 1))

	// The commit is re-judged and reports the real conflict.
	before := engine.Snapshot()
	generation, err := engine.Reload(candidate, 1)
	if !errors.Is(err, control.ErrBacklog) || generation != 1 {
		t.Fatalf("reload: %d %v", generation, err)
	}
	if !strings.Contains(err.Error(), "cannot remove queue \"bulk\" with backlog") {
		t.Fatalf("conflict should name the queued class: %v", err)
	}

	// The original state is preserved, and the preflight's validation version
	// is visibly stale.
	after := engine.Snapshot()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("conflicted reload changed state:\nbefore %+v\nafter %+v", before, after)
	}
	if after.Generation != 1 || after.Backlog.Packets != 1 || after.EventCursor != 1 {
		t.Fatalf("state after conflict: %+v", after)
	}
	if report.EventCursor == after.EventCursor || report.Generation != after.Generation {
		t.Fatalf("stale preflight version still matches: %+v vs %+v", report, after)
	}
}

func TestHTTPPreflight(t *testing.T) {
	engine, err := control.NewEngine(baseline(t), pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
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
	decode := func(response *httptest.ResponseRecorder) control.Preflight {
		t.Helper()
		var report control.Preflight
		if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode preflight: %v %s", err, response.Body)
		}
		return report
	}

	payload := new(bytes.Buffer)
	if err := control.WriteV1(payload, replacement(t)); err != nil {
		t.Fatal(err)
	}

	// The read-only verdict needs no control opt-in header.
	response := call(http.MethodPost, "/v1/config/preflight", payload.String(), "", "")
	report := decode(response)
	if response.Code != http.StatusOK || !report.Committable ||
		report.Generation != 1 || report.EventCursor != 0 {
		t.Fatalf("preflight: %d %+v", response.Code, report)
	}
	if etag := response.Header().Get("ETag"); etag != "\"1\"" {
		t.Fatalf("preflight ETag: %q", etag)
	}

	// Once the backlog changes, new caps conflict.
	add(t, engine, packet("other", 0, 1))
	capped := baseline(t)
	capped.GlobalQueue.Bytes = 1
	cappedPayload := new(bytes.Buffer)
	if err := control.WriteV1(cappedPayload, capped); err != nil {
		t.Fatal(err)
	}
	response = call(http.MethodPost, "/v1/config/preflight", cappedPayload.String(), "", "")
	report = decode(response)
	if response.Code != http.StatusOK || report.Committable || len(report.Conflicts) != 1 ||
		report.Conflicts[0].Kind != control.ConflictLimits {
		t.Fatalf("capped preflight: %d %+v", response.Code, report)
	}

	// A stale If-Match is a verdict, not an error status.
	response = call(http.MethodPost, "/v1/config/preflight", payload.String(), "\"9\"", "")
	if report = decode(response); response.Code != http.StatusOK || report.Committable ||
		!strings.Contains(report.Error, "generation") {
		t.Fatalf("stale preflight: %d %+v", response.Code, report)
	}

	// Bad input is rejected.
	if response := call(http.MethodPost, "/v1/config/preflight", "{", "", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid body: %d", response.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/config/preflight", strings.NewReader(payload.String()))
	req.RemoteAddr = (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12000}).String()
	req.Host = "127.0.0.1:31322"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing content type: %d", response.Code)
	}

	// Nothing above changed the engine: one enqueue event, no reload.
	if snapshot := engine.Snapshot(); snapshot.Generation != 1 ||
		snapshot.EventCursor != 1 || snapshot.Backlog.Packets != 1 {
		t.Fatalf("preflight changed state: %+v", snapshot)
	}

	// The preflight's validation version guards the real commit.
	response = call(http.MethodPut, "/v1/config", payload.String(), "\"1\"", "1")
	if response.Code != http.StatusOK || response.Header().Get("ETag") != "\"2\"" {
		t.Fatalf("commit after preflight: %d %s", response.Code, response.Body)
	}
}
