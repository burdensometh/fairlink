package queues

import "fmt"

type Overflow string

const (
	DropTail     Overflow = "drop-tail"
	DropHead     Overflow = "drop-head"
	Backpressure Overflow = "backpressure"
)

type Limits struct {
	Packets int `json:"packets"`
	Bytes   int `json:"bytes"`
}

const (
	MaxPackets = 1_000_000
	MaxBytes   = 128 << 20
)

func (l Limits) Validate() error {
	if l.Packets < 1 || l.Packets > MaxPackets || l.Bytes < 1 || l.Bytes > MaxBytes {
		return fmt.Errorf("queue limits out of range: %+v", l)
	}
	return nil
}

func (l Limits) holds(packets, bytes int) bool {
	return packets <= l.Packets && bytes <= l.Bytes
}

type Policy struct {
	Limits   Limits   `json:"limits"`
	Overflow Overflow `json:"overflow"`
}

func (p Policy) Validate() error {
	if err := p.Limits.Validate(); err != nil {
		return err
	}
	switch p.Overflow {
	case DropTail, DropHead, Backpressure:
		return nil
	default:
		return fmt.Errorf("unknown queue policy %q", p.Overflow)
	}
}

type Reason string

const (
	Admitted            Reason = "admitted"
	ClassLimit          Reason = "class-limit"
	GlobalLimit         Reason = "global-limit"
	EvictedHead         Reason = "evicted-head"
	PacketTooLarge      Reason = "packet-too-large"
	WouldBlockClass     Reason = "would-block-class"
	WouldBlockGlobal    Reason = "would-block-global"
	BackpressureExpired Reason = "backpressure-expired"
	AdmissionClosed     Reason = "admission-closed"
	TransportRejected   Reason = "transport-rejected"
)

func (r Reason) WouldBlock() bool {
	return r == WouldBlockClass || r == WouldBlockGlobal
}
