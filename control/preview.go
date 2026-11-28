package control

import (
	"fmt"
	"slices"

	"fairlink/classify"
)

type RouteVolume struct {
	Class      classify.FlowClass `json:"class"`
	Rule       int                `json:"rule"`
	Traffic    Volume             `json:"traffic"`
	Oversized  Volume             `json:"oversized"`
	LimitBytes int                `json:"admission_limit_bytes"`
}

type RouteChange struct {
	Previous   classify.FlowClass `json:"previous"`
	Previously int                `json:"previous_rule"`
	Next       classify.FlowClass `json:"next"`
	NextRule   int                `json:"next_rule"`
	Traffic    Volume             `json:"traffic"`
}

type Preview struct {
	Traffic   Volume        `json:"traffic"`
	Defaulted Volume        `json:"defaulted"`
	Oversized Volume        `json:"oversized"`
	Routes    []RouteVolume `json:"routes"`
	Changes   []RouteChange `json:"changes,omitempty"`
}

type routeKey struct {
	class string
	rule  int
}

type transition struct {
	before routeKey
	after  routeKey
}

// PreviewFixture applies the configured selectors to each wire record.
// Oversized counts cover admission's fixed byte limits. Pressure from
// competing traffic remains a property of the running queue. Wire fixtures
// carry no ingress identity, so this is equivalent to PreviewIngress with an
// empty ingress name.
func PreviewFixture(config Config, previous *Config, packets []classify.PacketEnvelope) (Preview, error) {
	return PreviewIngress(config, previous, packets, "")
}

// PreviewIngress previews frames as if every one arrived on the named local
// listener. The name is matched exactly as the service sets it at admission,
// so the same ingress name and frame resolve to the same rule in preview and
// in the running engine.
func PreviewIngress(config Config, previous *Config, packets []classify.PacketEnvelope, ingress string) (Preview, error) {
	if ingress != "" && !classify.ValidName(ingress) {
		return Preview{}, fmt.Errorf("invalid ingress name %q", ingress)
	}
	active, err := config.compile(1)
	if err != nil {
		return Preview{}, fmt.Errorf("preview config: %w", err)
	}
	var old *compiledConfig
	if previous != nil {
		old, err = previous.compile(1)
		if err != nil {
			return Preview{}, fmt.Errorf("previous config: %w", err)
		}
	}
	routes := make(map[routeKey]RouteVolume)
	changes := make(map[transition]RouteChange)
	result := Preview{}
	for index, packet := range packets {
		if err := packet.Validate(); err != nil {
			return Preview{}, fmt.Errorf("fixture packet %d: %w", index+1, err)
		}
		packet.Ingress = ingress
		match := active.table.Lookup(packet)
		key := routeKey{class: match.Class.Name, rule: match.Rule}
		route, found := routes[key]
		if !found {
			capacity := min(config.GlobalQueue.Bytes, active.policies[key.class].Limits.Bytes)
			route = RouteVolume{Class: match.Class, Rule: match.Rule, LimitBytes: capacity}
		}
		size := packet.Size()
		result.Traffic.add(size)
		route.Traffic.add(size)
		if size > route.LimitBytes {
			route.Oversized.add(size)
			result.Oversized.add(size)
		}
		if match.Rule == classify.DefaultRule {
			result.Defaulted.add(size)
		}
		routes[key] = route
		if old != nil {
			recordTransition(changes, old.table.Lookup(packet), match, size)
		}
	}
	result.Routes = make([]RouteVolume, 0, len(routes))
	for _, route := range routes {
		result.Routes = append(result.Routes, route)
	}
	slices.SortFunc(result.Routes, func(a, b RouteVolume) int {
		return compareRoute(a.Class.Name, a.Rule, b.Class.Name, b.Rule)
	})
	for _, change := range changes {
		result.Changes = append(result.Changes, change)
	}
	slices.SortFunc(result.Changes, func(a, b RouteChange) int {
		order := compareRoute(a.Previous.Name, a.Previously, b.Previous.Name, b.Previously)
		if order == 0 {
			order = compareRoute(a.Next.Name, a.NextRule, b.Next.Name, b.NextRule)
		}
		return order
	})
	return result, nil
}

func compareRoute(classA string, ruleA int, classB string, ruleB int) int {
	if classA < classB {
		return -1
	}
	if classA > classB {
		return 1
	}
	return ruleA - ruleB
}

func recordTransition(changes map[transition]RouteChange, before, after classify.Match, size int) {
	if before.Class == after.Class && before.Rule == after.Rule {
		return
	}
	key := transition{
		before: routeKey{class: before.Class.Name, rule: before.Rule},
		after:  routeKey{class: after.Class.Name, rule: after.Rule},
	}
	change, found := changes[key]
	if !found {
		change = RouteChange{
			Previous: before.Class, Previously: before.Rule,
			Next: after.Class, NextRule: after.Rule,
		}
	}
	change.Traffic.add(size)
	changes[key] = change
}
