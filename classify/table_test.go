package classify

import "testing"

func TestRuleOrderingDefaultAndIsolation(t *testing.T) {
	mark := Mark(7)
	classes := []FlowClass{{Name: "first", Group: "data", Priority: Regular}, {Name: "default", Group: "data", Priority: Control}}
	rules := []Rule{
		{Prefix: "voice", Mark: &mark, Class: "first"},
		{Prefix: "voice", Class: "default"},
	}
	table, err := Compile(9, classes, rules, "default")
	if err != nil {
		t.Fatal(err)
	}
	mark = 8
	classes[0].Name = "changed"
	rules[0].Class = "changed"

	for _, tc := range []struct {
		flow string
		mark Mark
		want string
		rule int
	}{
		{"voice-1", 7, "first", 0},
		{"voice-1", 8, "default", 1},
		{"other", 7, "default", DefaultRule},
	} {
		packet := PacketEnvelope{Flow: tc.flow, Mark: tc.mark}
		result := table.Lookup(packet)
		if result.Class.Name != tc.want || result.Rule != tc.rule || result.Generation != 9 {
			t.Errorf("%+v: %+v", tc, result)
		}
		explain := table.Explain(packet)
		if explain.Match != result {
			t.Errorf("explanation differs: %+v", explain)
		}
	}
	explanation := table.Explain(PacketEnvelope{Flow: "voice", Mark: 7})
	*explanation.Decisions[0].Mark = 0
	if table.Lookup(PacketEnvelope{Flow: "voice", Mark: 7}).Rule != 0 {
		t.Fatal("diagnostics mutated the active table")
	}
}

func TestRejectDuplicateSelector(t *testing.T) {
	class := FlowClass{Name: "data", Group: "root", Priority: Regular}
	one := Rule{Prefix: "a", Class: "data"}
	if _, err := Compile(1, []FlowClass{class}, []Rule{one, one}, "data"); err == nil {
		t.Fatal("duplicate selector accepted")
	}
}

func TestIngressSelectorDistinguishesIdenticalFrames(t *testing.T) {
	classes := []FlowClass{
		{Name: "alpha", Group: "root", Priority: Regular},
		{Name: "beta", Group: "root", Priority: Regular},
		{Name: "fallback", Group: "root", Priority: Regular},
	}
	rules := []Rule{
		{Ingress: "front", Class: "alpha"},
		{Ingress: "back", Mark: markPtr(5), Class: "beta"},
	}
	table, err := Compile(4, classes, rules, "fallback")
	if err != nil {
		t.Fatal(err)
	}
	frame := PacketEnvelope{Flow: "voice-1", Mark: 5, Sequence: 9, Body: []byte{1}}
	for _, tc := range []struct {
		ingress string
		class   string
		rule    int
	}{
		{"front", "alpha", 0},
		{"back", "beta", 1},
		{"", "fallback", DefaultRule},
		{"other", "fallback", DefaultRule},
	} {
		frame.Ingress = tc.ingress
		match := table.Lookup(frame)
		if match.Class.Name != tc.class || match.Rule != tc.rule || match.Generation != 4 {
			t.Errorf("ingress %q: %+v", tc.ingress, match)
		}
		explain := table.Explain(frame)
		if explain.Match != match || explain.Ingress != tc.ingress {
			t.Errorf("explanation for %q differs: %+v", tc.ingress, explain)
		}
		for i, decision := range explain.Decisions {
			if decision.IngressOK != (rules[i].Ingress == "" || rules[i].Ingress == tc.ingress) {
				t.Errorf("ingress decision %d wrong: %+v", i, decision)
			}
		}
	}
}

func TestRejectIngressDuplicatesAndInvalidNames(t *testing.T) {
	class := FlowClass{Name: "data", Group: "root", Priority: Regular}
	one := Rule{Ingress: "front", Class: "data"}
	if _, err := Compile(1, []FlowClass{class}, []Rule{one, one}, "data"); err == nil {
		t.Fatal("duplicate ingress selector accepted")
	}
	if _, err := Compile(1, []FlowClass{class}, []Rule{{Ingress: "Front", Class: "data"}}, "data"); err == nil {
		t.Fatal("invalid ingress name accepted")
	}
	// A prefix-only rule and an ingress-only rule share no selector.
	rules := []Rule{{Prefix: "a", Class: "data"}, {Ingress: "a", Class: "data"}}
	if _, err := Compile(1, []FlowClass{class}, rules, "data"); err != nil {
		t.Fatalf("distinct selectors rejected: %v", err)
	}
}

func markPtr(mark Mark) *Mark { return &mark }
