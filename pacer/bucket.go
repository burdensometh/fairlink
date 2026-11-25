package pacer

import (
	"fmt"
	"time"
)

const (
	Scale       = int64(time.Second)
	MaxRate     = 1_000_000_000
	MaxCapacity = 16 << 20
)

type Spec struct {
	BytesPerSecond int64 `json:"bytes_per_second"`
	BurstBytes     int64 `json:"burst_bytes"`
	DebtBytes      int64 `json:"debt_bytes,omitempty"`
}

func (s Spec) Validate() error {
	if s.BytesPerSecond <= 0 || s.BytesPerSecond > MaxRate {
		return fmt.Errorf("rate must be between 1 and %d bytes per second", MaxRate)
	}
	if s.BurstBytes <= 0 || s.BurstBytes > MaxCapacity {
		return fmt.Errorf("burst must be between 1 and %d bytes", MaxCapacity)
	}
	if s.DebtBytes < 0 || s.DebtBytes > s.BurstBytes {
		return fmt.Errorf("debt must be between zero and the burst")
	}
	return nil
}

type bucket struct {
	spec Spec
	free int64 // nano-bytes, signed for outstanding rate debt
	last time.Time
}

func newBucket(spec Spec, now time.Time, fill bool) bucket {
	bucket := bucket{spec: spec, last: now}
	if fill {
		bucket.free = spec.BurstBytes * Scale
	}
	return bucket
}

func (b *bucket) refill(now time.Time) {
	elapsed := now.Sub(b.last).Nanoseconds()
	if elapsed <= 0 {
		return
	}
	b.last = now
	ceiling := b.spec.BurstBytes * Scale
	missing := ceiling - b.free
	// Saturate first, so elapsed times spanning years cannot overflow.
	if elapsed >= ceilDiv(missing, b.spec.BytesPerSecond) {
		b.free = ceiling
		return
	}
	b.free += elapsed * b.spec.BytesPerSecond
}

func (b *bucket) readiness(now time.Time, size int) time.Time {
	missing := int64(size)*Scale - b.free - b.spec.DebtBytes*Scale
	if missing <= 0 {
		return now
	}
	return maxTime(now, b.last).Add(time.Duration(ceilDiv(missing, b.spec.BytesPerSecond)))
}

func ceilDiv(value, divisor int64) int64 {
	return value/divisor + int64(boolInt(value%divisor != 0))
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (b bucket) reconfigure(spec Spec, now time.Time, paused bool) bucket {
	if !paused {
		b.refill(now)
	}
	b.spec = spec
	b.free = min(b.free, spec.BurstBytes*Scale)
	b.last = maxTime(now, b.last)
	return b
}
