package queues

import (
	"fmt"
	"time"
)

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
	MaxPackets        = 1_000_000
	MaxBytes          = 128 << 20
	MaxResidencyLimit = 86_400_000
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
	// MaxResidencyMS bounds how long an admitted packet may remain queued.
	// Zero leaves packets in the queue without a deadline.
	MaxResidencyMS int `json:"max_residency_ms,omitempty"`
}

func (p Policy) Validate() error {
	if err := p.Limits.Validate(); err != nil {
		return err
	}
	if p.MaxResidencyMS < 0 || p.MaxResidencyMS > MaxResidencyLimit {
		return fmt.Errorf("max_residency_ms must be between 0 and %d", MaxResidencyLimit)
	}
	switch p.Overflow {
	case DropTail, DropHead, Backpressure:
		return nil
	default:
		return fmt.Errorf("unknown queue policy %q", p.Overflow)
	}
}

// Deadline returns the instant a packet admitted at queuedAt must leave the
// queue, measured from the admission timestamp.
func (p Policy) Deadline(queuedAt time.Time) (time.Time, bool) {
	if p.MaxResidencyMS <= 0 {
		return time.Time{}, false
	}
	return queuedAt.Add(time.Duration(p.MaxResidencyMS) * time.Millisecond), true
}

func (p Policy) expired(queuedAt, now time.Time) bool {
	deadline, bounded := p.Deadline(queuedAt)
	return bounded && !now.Before(deadline)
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
	ResidencyExpired    Reason = "residency-expired"
	TransportRejected   Reason = "transport-rejected"
)

func (r Reason) WouldBlock() bool {
	return r == WouldBlockClass || r == WouldBlockGlobal
}
