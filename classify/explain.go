package classify

import "strings"

type RuleDecision struct {
	Rule      int    `json:"rule"`
	Prefix    string `json:"prefix,omitempty"`
	Mark      *Mark  `json:"mark,omitempty"`
	Ingress   string `json:"ingress,omitempty"`
	Class     string `json:"class"`
	PrefixOK  bool   `json:"prefix_matches"`
	MarkOK    bool   `json:"mark_matches"`
	IngressOK bool   `json:"ingress_matches"`
	Chosen    bool   `json:"chosen"`
}

type Explanation struct {
	Flow      string         `json:"flow"`
	Mark      Mark           `json:"mark"`
	Ingress   string         `json:"ingress,omitempty"`
	Decisions []RuleDecision `json:"rules_examined"`
	Match     Match          `json:"match"`
}

func (t *Table) Explain(packet PacketEnvelope) Explanation {
	match := t.Lookup(packet)
	count := len(t.rules)
	if match.Rule != DefaultRule {
		count = match.Rule + 1
	}
	explanation := Explanation{
		Flow: packet.Flow, Mark: packet.Mark, Ingress: packet.Ingress, Match: match,
		Decisions: make([]RuleDecision, 0, count),
	}
	for i, entry := range t.rules[:count] {
		rule := entry.rule
		decision := RuleDecision{
			Rule: i, Prefix: rule.Prefix, Ingress: rule.Ingress, Class: entry.class.Name,
			PrefixOK:  rule.Prefix == "" || strings.HasPrefix(packet.Flow, rule.Prefix),
			MarkOK:    rule.Mark == nil || *rule.Mark == packet.Mark,
			IngressOK: rule.Ingress == "" || rule.Ingress == packet.Ingress,
			Chosen:    i == match.Rule,
		}
		if rule.Mark != nil {
			mark := *rule.Mark
			decision.Mark = &mark
		}
		explanation.Decisions = append(explanation.Decisions, decision)
	}
	return explanation
}
