package classify

import (
	"fmt"
	"strings"
)

const (
	HeaderBytes    = 16
	MaxBodyBytes   = 1172
	MaxPacketBytes = HeaderBytes + 32 + MaxBodyBytes
	MaxMark        = 63
	// MaxDSCP is the six-bit differentiated services codepoint range.
	MaxDSCP = 63
)

type Mark uint8

type PacketEnvelope struct {
	Flow     string
	Sequence uint64
	Mark     Mark
	// EgressDSCP carries the class DSCP captured at enqueue time. It is not
	// part of the v1 wire frame; the egress socket applies it to the IPv4
	// header of this datagram only. Zero means the default service marking.
	EgressDSCP uint8
	Body       []byte
}

// Size is the number of bytes charged to the shaper, including the Fairlink
// header and flow identifier. IP and UDP overhead are outside the v1 contract.
func (p PacketEnvelope) Size() int {
	return HeaderBytes + len(p.Flow) + len(p.Body)
}

func (p PacketEnvelope) Clone() PacketEnvelope {
	p.Body = append([]byte(nil), p.Body...)
	return p
}

func ValidName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for _, ch := range name {
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

func (p PacketEnvelope) Validate() error {
	if !ValidName(p.Flow) {
		return fmt.Errorf("invalid flow name %q", p.Flow)
	}
	if p.Mark > MaxMark {
		return fmt.Errorf("invalid flow mark %d", p.Mark)
	}
	if len(p.Body) > MaxBodyBytes {
		return fmt.Errorf("invalid datagram size %d", p.Size())
	}
	return nil
}

type Priority string

const (
	Regular Priority = "regular"
	Control Priority = "control"
)

type FlowClass struct {
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	Priority Priority `json:"priority"`
	// DSCP is the optional six-bit IPv4 egress mark applied to datagrams that
	// join this class. It is omitted for the default (zero) marking.
	DSCP uint8 `json:"dscp,omitempty"`
}

func (c FlowClass) Validate() error {
	if !ValidName(c.Name) || !ValidName(c.Group) {
		return fmt.Errorf("invalid class name or group for %q", c.Name)
	}
	if c.Priority != Regular && c.Priority != Control {
		return fmt.Errorf("invalid priority %q for class %q", c.Priority, c.Name)
	}
	if c.DSCP > MaxDSCP {
		return fmt.Errorf("invalid dscp %d for class %q", c.DSCP, c.Name)
	}
	return nil
}

// SameIdentity reports whether two class definitions share the routing and
// scheduling identity that must stay fixed while a class holds a backlog. The
// optional DSCP mark is excluded: it is snapshotted per datagram at enqueue
// time, so a generation may change it without disturbing queued packets.
func (c FlowClass) SameIdentity(other FlowClass) bool {
	return c.Name == other.Name && c.Group == other.Group && c.Priority == other.Priority
}

type Rule struct {
	Prefix string `json:"prefix,omitempty"`
	Mark   *Mark  `json:"mark,omitempty"`
	Class  string `json:"class"`
}

func (r Rule) validate() error {
	if r.Prefix == "" && r.Mark == nil {
		return fmt.Errorf("rule for %q has no selector", r.Class)
	}
	if r.Prefix != "" && !ValidName(r.Prefix) {
		return fmt.Errorf("invalid flow prefix %q", r.Prefix)
	}
	if r.Mark != nil && *r.Mark > MaxMark {
		return fmt.Errorf("invalid rule mark %d", *r.Mark)
	}
	return nil
}

func (r Rule) matches(p PacketEnvelope) bool {
	return (r.Prefix == "" || strings.HasPrefix(p.Flow, r.Prefix)) &&
		(r.Mark == nil || *r.Mark == p.Mark)
}

type Match struct {
	Class      FlowClass `json:"class"`
	Generation uint64    `json:"generation"`
	Rule       int       `json:"rule"`
	// EgressDSCP is the class DSCP captured for this match. It is stored
	// separately from Class so that a later generation changing only the mark
	// cannot alter an already queued datagram.
	EgressDSCP uint8 `json:"egress_dscp,omitempty"`
}

const DefaultRule = -1
