package link

import (
	"context"
	"fmt"
	"time"
)

type Status string

const (
	Accepted  Status = "accepted"
	Retryable Status = "retryable"
	Rejected  Status = "rejected"
)

type LinkFeedback struct {
	Status Status    `json:"status"`
	Bytes  int       `json:"bytes"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

func (f LinkFeedback) Normalize(expected int) LinkFeedback {
	switch f.Status {
	case Accepted:
		if f.Bytes == expected {
			return f
		}
		return LinkFeedback{Status: Rejected, Reason: "uncertain-write", At: f.At}
	case Retryable, Rejected:
		if f.Bytes != 0 {
			// A transport with uncertain delivery cannot be retried safely.
			return LinkFeedback{Status: Rejected, Reason: "uncertain-write", At: f.At}
		}
		if f.Reason == "" {
			f.Reason = "write-failed"
		}
		return f
	default:
		return LinkFeedback{Status: Rejected, Reason: "invalid-feedback", At: f.At}
	}
}

func (f LinkFeedback) Err() error {
	if f.Status == Accepted {
		return nil
	}
	return fmt.Errorf("link %s: %s", f.Status, f.Reason)
}

// Sender returns accepted only for a completed datagram write. Retryable
// means nothing was written and resubmitting the same sequence is safe. The
// sender is responsible for forwarding the frame's exact wire bytes.
type Sender interface {
	Send(context.Context, Frame) LinkFeedback
}

type SendFunc func(context.Context, Frame) LinkFeedback

func (f SendFunc) Send(ctx context.Context, frame Frame) LinkFeedback {
	return f(ctx, frame)
}
