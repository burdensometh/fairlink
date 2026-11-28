package scheduler

import (
	"fmt"
	"time"

	"fairlink/classify"
	"fairlink/link"
)

const (
	MinQuantum      = 64
	MaxQuantum      = 64 << 10
	MaxControlBurst = 1 << 20
)

type Class struct {
	FlowClass classify.FlowClass
	Quantum   int
}

type Options struct {
	ControlBurstBytes int `json:"control_burst_bytes"`
	RetryLimit        int `json:"retry_limit"`
	RetryDelayMS      int `json:"retry_delay_ms"`
	BatchSize         int `json:"batch_size"`
}

func (o Options) Validate() error {
	if o.ControlBurstBytes < link.MaxWireBytes || o.ControlBurstBytes > MaxControlBurst {
		return fmt.Errorf("control burst must be %d–%d bytes", link.MaxWireBytes, MaxControlBurst)
	}
	if o.RetryLimit < 0 || o.RetryLimit > 12 || o.RetryDelayMS < 1 || o.RetryDelayMS > 10_000 {
		return fmt.Errorf("retry limit or delay out of bounds")
	}
	if o.BatchSize < 1 || o.BatchSize > 256 {
		return fmt.Errorf("scheduler batch size must be between 1 and 256")
	}
	return nil
}

func (o Options) RetryDelay(failures int) time.Duration {
	shift := max(0, min(failures-1, 10))
	return min(time.Minute, (time.Duration(o.RetryDelayMS)*time.Millisecond)<<shift)
}
