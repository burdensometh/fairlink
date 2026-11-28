package link

import (
	"context"
	"errors"
	"fmt"
)

type CaptureOptions struct {
	Expected   uint64
	EventLimit int
	Frames     *FixtureWriter
}

// Capture runs against an independent receive socket. An expected count of
// zero captures until the context ends. Captured frames keep the exact wire
// bytes and version that arrived.
func Capture(ctx context.Context, reader *UDPReader, options CaptureOptions) (ProbeReport, error) {
	probe, err := NewProbe(options.EventLimit)
	if err != nil {
		return ProbeReport{}, err
	}
	var captureError error
	readError := reader.Read(ctx, func(event ReceiveEvent) bool {
		probe.Record(event)
		if event.Err == nil && options.Frames != nil {
			if err := options.Frames.AppendFrame(event.Frame); err != nil {
				captureError = fmt.Errorf("capture datagram: %w", err)
				return false
			}
		}
		return options.Expected == 0 || probe.Packets() < options.Expected
	})
	if options.Frames != nil {
		captureError = errors.Join(captureError, options.Frames.Close())
	}
	report := probe.Report()
	if options.Expected != 0 && report.Packets != options.Expected {
		captureError = errors.Join(captureError, fmt.Errorf("received %d of %d expected datagrams", report.Packets, options.Expected))
	}
	if options.Expected == 0 && errors.Is(readError, ctx.Err()) {
		readError = nil
	}
	return report, errors.Join(captureError, readError)
}
