package control_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fairlink/classify"
	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
)

// ingressConfig adds two named-ingress rules to the baseline config.
func ingressConfig(t *testing.T) control.Config {
	t.Helper()
	config := baseline(t)
	config.Rules = append([]classify.Rule{
		{Ingress: "front", Class: "voice"},
		{Ingress: "back", Class: "signal"},
	}, config.Rules...)
	if err := config.Check(); err != nil {
		t.Fatal(err)
	}
	return config
}

func TestPreviewAndEnqueueAgreeOnIngress(t *testing.T) {
	config := ingressConfig(t)
	frame := packet("voice-1", 14, 1)
	for _, ingress := range []string{"front", "back", "", "other"} {
		preview, err := control.PreviewIngress(config, nil, []classify.PacketEnvelope{frame}, ingress)
		if err != nil {
			t.Fatal(err)
		}
		if len(preview.Routes) != 1 {
			t.Fatalf("ingress %q routes: %+v", ingress, preview.Routes)
		}
		clock := pacer.NewManualClock(time.Unix(1, 0))
		engine, err := control.NewEngine(config, clock, link.SendFunc(acceptInMemory), control.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		frame.Ingress = ingress
		admission, err := engine.Admit(frame)
		if err != nil {
			t.Fatal(err)
		}
		want := preview.Routes[0]
		if admission.Match.Class.Name != want.Class.Name || admission.Match.Rule != want.Rule {
			t.Errorf("ingress %q: preview %+v enqueue %+v", ingress, want, admission.Match)
		}
	}
}

func TestPreviewFixtureIgnoresIngressIdentity(t *testing.T) {
	config := ingressConfig(t)
	frame := packet("voice-1", 14, 1)
	plain, err := control.PreviewFixture(config, nil, []classify.PacketEnvelope{frame})
	if err != nil {
		t.Fatal(err)
	}
	unnamed, err := control.PreviewIngress(config, nil, []classify.PacketEnvelope{frame}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Routes) != 1 || len(unnamed.Routes) != 1 ||
		plain.Routes[0].Class != unnamed.Routes[0].Class || plain.Routes[0].Rule != unnamed.Routes[0].Rule {
		t.Fatalf("unnamed preview differs: %+v %+v", plain, unnamed)
	}
	frame.Ingress = "front"
	if _, err := control.PreviewFixture(config, nil, []classify.PacketEnvelope{frame}); err != nil {
		t.Fatalf("fixture preview should not require ingress: %v", err)
	}
}

func TestServiceNamedIngressesClassifyIndependently(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe, err := link.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	service, err := control.OpenService(ingressConfig(t), control.ServiceOptions{
		Ingresses: []control.Ingress{
			{Name: "front", Address: "127.0.0.1:0"},
			{Name: "back", Address: "127.0.0.1:0"},
		},
		HTTP: "127.0.0.1:0", Egress: probe.Addr(),
		WriteTimeout: 100 * time.Millisecond, DrainTimeout: time.Second,
	}, control.Hooks{})
	if err != nil {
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
	endpoints := service.Endpoints()
	if endpoints.Ingress != "" || len(endpoints.Ingresses) != 2 {
		t.Fatalf("endpoints: %+v", endpoints)
	}
	frame := packet("voice-1", 14, 1)
	for _, entry := range endpoints.Ingresses {
		writer, err := link.DialUDP(entry.Address, 100*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := link.Inject(ctx, writer, []classify.PacketEnvelope{frame}, 0); err != nil {
			t.Fatal(err)
		}
		writer.Close()
	}
	report, err := link.Capture(ctx, probe, link.CaptureOptions{Expected: 2, EventLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := control.Reconcile(service.Engine.History(0, 10), report)
	if err != nil || !verified.Equal() || verified.Matched.Packets != 2 {
		t.Fatalf("reconcile: %+v %v", verified, err)
	}
	classes := make(map[string]bool)
	for _, share := range verified.ClassShares {
		classes[share.Class] = true
	}
	if !classes["voice"] || !classes["signal"] {
		t.Fatalf("identical frames did not split by ingress: %+v", verified.ClassShares)
	}
}

func TestServiceRejectsAmbiguousIngressLists(t *testing.T) {
	config := baseline(t)
	for _, options := range []control.ServiceOptions{
		{},
		{Ingress: "127.0.0.1:0", Ingresses: []control.Ingress{{Name: "a", Address: "127.0.0.1:0"}}},
		{Ingresses: []control.Ingress{{Address: "127.0.0.1:0"}, {Address: "127.0.0.1:0"}}},
		{Ingresses: []control.Ingress{{Name: "a", Address: "127.0.0.1:0"}, {Name: "a", Address: "127.0.0.1:0"}}},
		{Ingresses: []control.Ingress{{Name: "Bad", Address: "127.0.0.1:0"}}},
	} {
		options.Egress = "127.0.0.1:1"
		options.HTTP = "127.0.0.1:0"
		options.WriteTimeout = 100 * time.Millisecond
		options.DrainTimeout = time.Second
		if service, err := control.OpenService(config, options, control.Hooks{}); err == nil {
			service.Close()
			t.Errorf("accepted ambiguous ingress options: %+v", options)
		}
	}
}

func TestHTTPClassifyAcceptsIngress(t *testing.T) {
	config := ingressConfig(t)
	engine, err := control.NewEngine(config, pacer.WallClock{}, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	call := func(target string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12000}).String()
		req.Host = "127.0.0.1:31322"
		response := httptest.NewRecorder()
		engine.Handler().ServeHTTP(response, req)
		return response.Code, response.Body.String()
	}
	if code, body := call("/v1/classify?flow=voice-1&mark=14&ingress=front"); code != http.StatusOK ||
		!strings.Contains(body, `"name":"voice"`) || !strings.Contains(body, `"ingress_matches":true`) {
		t.Fatalf("ingress classify: %d %s", code, body)
	}
	if code, body := call("/v1/classify?flow=voice-1&mark=14&ingress=back"); code != http.StatusOK ||
		!strings.Contains(body, `"name":"signal"`) {
		t.Fatalf("second ingress classify: %d %s", code, body)
	}
	if code, _ := call("/v1/classify?flow=voice-1&ingress=Bad"); code != http.StatusBadRequest {
		t.Fatalf("invalid ingress accepted: %d", code)
	}
}

func TestQueuedIngressPacketKeepsAdmissionMatchAcrossReload(t *testing.T) {
	config := ingressConfig(t)
	clock := pacer.NewManualClock(time.Unix(1, 0))
	engine, err := control.NewEngine(config, clock, link.SendFunc(acceptInMemory), control.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	queued := packet("voice-1", 14, 1)
	queued.Ingress = "front"
	admission := add(t, engine, queued)
	if admission.Match.Class.Name != "voice" || admission.Match.Generation != 1 {
		t.Fatalf("queued match: %+v", admission.Match)
	}

	// Remove the ingress rule; the queued packet must still carry rule 0 and
	// generation 1 when it is finally sent.
	next := config
	next.Rules = next.Rules[1:]
	if _, err := engine.Reload(next, 1); err != nil {
		t.Fatal(err)
	}
	fresh := packet("voice-1", 14, 2)
	fresh.Ingress = "front"
	if got := add(t, engine, fresh); got.Match.Class.Name != "voice" || got.Match.Rule != 2 || got.Match.Generation != 2 {
		t.Fatalf("post-reload match: %+v", got.Match)
	}
	step(t, engine, control.Sent)
	var sent *control.Event
	for _, event := range engine.History(0, 10).Events {
		if event.Kind == control.EventSend && event.Packet != nil && event.Packet.Sequence == 1 {
			event := event
			sent = &event
		}
	}
	if sent == nil || sent.Generation != 1 || sent.Packet.Ingress != "front" {
		t.Fatalf("pre-reload packet changed: %+v", sent)
	}
}
