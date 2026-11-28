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

func TestClassDSCPValidationAndLookupCarriesMark(t *testing.T) {
	marked := FlowClass{Name: "voice", Group: "root", Priority: Regular, DSCP: 46}
	plain := FlowClass{Name: "bulk", Group: "root", Priority: Regular}
	table, err := Compile(3, []FlowClass{marked, plain}, nil, "bulk")
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Lookup(PacketEnvelope{Flow: "anything"}); got.Class.DSCP != 0 {
		t.Fatalf("default class should carry no DSCP, got %d", got.Class.DSCP)
	}
	withRule, err := Compile(3,
		[]FlowClass{marked, plain},
		[]Rule{{Prefix: "voice", Class: "voice"}}, "bulk")
	if err != nil {
		t.Fatal(err)
	}
	match := withRule.Lookup(PacketEnvelope{Flow: "voice-9"})
	if match.Class.Name != "voice" || match.Class.DSCP != 46 {
		t.Fatalf("matched class lost its DSCP: %+v", match)
	}

	invalid := FlowClass{Name: "bad", Group: "root", Priority: Regular, DSCP: MaxDSCP + 1}
	if _, err := Compile(1, []FlowClass{invalid}, nil, "bad"); err == nil {
		t.Fatal("DSCP above six bits accepted")
	}
}
