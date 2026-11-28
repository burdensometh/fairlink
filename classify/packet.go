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
)

type Mark uint8

type PacketEnvelope struct {
	Flow     string
	Sequence uint64
	Mark     Mark
	Body     []byte
	// Ingress identifies the local listener that received the datagram. It is
	// out-of-band metadata: the v1 wire header never carries it, and the
	// service assigns it from the bound listener alone.
	Ingress string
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
	if p.Ingress != "" && !ValidName(p.Ingress) {
		return fmt.Errorf("invalid ingress name %q", p.Ingress)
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
}

func (c FlowClass) Validate() error {
	if !ValidName(c.Name) || !ValidName(c.Group) {
		return fmt.Errorf("invalid class name or group for %q", c.Name)
	}
	if c.Priority != Regular && c.Priority != Control {
		return fmt.Errorf("invalid priority %q for class %q", c.Priority, c.Name)
	}
	return nil
}

type Rule struct {
	Prefix  string `json:"prefix,omitempty"`
	Mark    *Mark  `json:"mark,omitempty"`
	Ingress string `json:"ingress,omitempty"`
	Class   string `json:"class"`
}

func (r Rule) validate() error {
	if r.Prefix == "" && r.Mark == nil && r.Ingress == "" {
		return fmt.Errorf("rule for %q has no selector", r.Class)
	}
	if r.Prefix != "" && !ValidName(r.Prefix) {
		return fmt.Errorf("invalid flow prefix %q", r.Prefix)
	}
	if r.Mark != nil && *r.Mark > MaxMark {
		return fmt.Errorf("invalid rule mark %d", *r.Mark)
	}
	if r.Ingress != "" && !ValidName(r.Ingress) {
		return fmt.Errorf("invalid rule ingress %q", r.Ingress)
	}
	return nil
}

func (r Rule) matches(p PacketEnvelope) bool {
	return (r.Prefix == "" || strings.HasPrefix(p.Flow, r.Prefix)) &&
		(r.Mark == nil || *r.Mark == p.Mark) &&
		(r.Ingress == "" || r.Ingress == p.Ingress)
}

type Match struct {
	Class      FlowClass `json:"class"`
	Generation uint64    `json:"generation"`
	Rule       int       `json:"rule"`
}

const DefaultRule = -1
