package classify

import "fmt"

const (
	MaxClasses = 256
	MaxRules   = 4096
)

type Table struct {
	generation uint64
	rules      []compiledRule
	fallback   FlowClass
}

type compiledRule struct {
	rule  Rule
	class FlowClass
}

func Compile(generation uint64, classes []FlowClass, rules []Rule, fallback string) (*Table, error) {
	if generation == 0 {
		return nil, fmt.Errorf("classifier generation must be positive")
	}
	if len(classes) == 0 || len(classes) > MaxClasses || len(rules) > MaxRules {
		return nil, fmt.Errorf("classifier exceeds class or rule limits")
	}
	storedClasses := make(map[string]FlowClass, len(classes))
	for _, class := range classes {
		if err := class.Validate(); err != nil {
			return nil, err
		}
		if _, found := storedClasses[class.Name]; found {
			return nil, fmt.Errorf("duplicate class %q", class.Name)
		}
		storedClasses[class.Name] = class
	}
	defaultClass, found := storedClasses[fallback]
	if !found {
		return nil, fmt.Errorf("default class %q does not exist", fallback)
	}

	type selector struct {
		prefix string
		mark   int
	}
	seen := make(map[selector]struct{}, len(rules))
	storedRules := make([]compiledRule, len(rules))
	for i, rule := range rules {
		if err := rule.validate(); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		class, found := storedClasses[rule.Class]
		if !found {
			return nil, fmt.Errorf("rule %d targets unknown class %q", i, rule.Class)
		}
		key := selector{prefix: rule.Prefix, mark: -1}
		if rule.Mark != nil {
			mark := *rule.Mark
			key.mark = int(mark)
			rule.Mark = &mark
		}
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("rule %d duplicates an earlier selector", i)
		}
		seen[key] = struct{}{}
		storedRules[i] = compiledRule{rule: rule, class: class}
	}
	return &Table{
		generation: generation,
		rules:      storedRules,
		fallback:   defaultClass,
	}, nil
}

func (t *Table) Lookup(packet PacketEnvelope) Match {
	for i, entry := range t.rules {
		if entry.rule.matches(packet) {
			return Match{Class: entry.class, Generation: t.generation, Rule: i, EgressDSCP: entry.class.DSCP}
		}
	}
	return Match{Class: t.fallback, Generation: t.generation, Rule: DefaultRule, EgressDSCP: t.fallback.DSCP}
}
