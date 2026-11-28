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

// ValidateReservation checks a minimum reservation against the owning class
// limits. A nil reservation disables the feature and leaves queue policy alone.
func (l Limits) ValidateReservation(reservation *Limits) error {
	if reservation == nil {
		return nil
	}
	if err := reservation.Validate(); err != nil {
		return fmt.Errorf("queue reservation out of range: %w", err)
	}
	if reservation.Packets > l.Packets || reservation.Bytes > l.Bytes {
		return fmt.Errorf("queue reservation %+v exceeds class limits %+v", *reservation, l)
	}
	return nil
}

func (l Limits) holds(packets, bytes int) bool {
	return packets <= l.Packets && bytes <= l.Bytes
}

type Policy struct {
	Limits   Limits   `json:"limits"`
	Overflow Overflow `json:"overflow"`
	Reserved *Limits  `json:"reserved,omitempty"`
}

func (p Policy) Validate() error {
	if err := p.Limits.Validate(); err != nil {
		return err
	}
	if err := p.Limits.ValidateReservation(p.Reserved); err != nil {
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
	ReclaimedBacklog    Reason = "reclaimed-backlog"
	PacketTooLarge      Reason = "packet-too-large"
	WouldBlockClass     Reason = "would-block-class"
	WouldBlockGlobal    Reason = "would-block-global"
	BackpressureExpired Reason = "backpressure-expired"
	TransportRejected   Reason = "transport-rejected"
)

func (r Reason) WouldBlock() bool {
	return r == WouldBlockClass || r == WouldBlockGlobal
}

// ProcessedDrop reports whether a drop with this reason removes a packet that
// had previously entered a queue, so conservation accounting treats it as
// processed rather than as a rejected arrival.
func (r Reason) ProcessedDrop() bool {
	return r == EvictedHead || r == ReclaimedBacklog || r == TransportRejected
}
