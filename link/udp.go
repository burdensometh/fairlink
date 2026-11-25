package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"fairlink/classify"
)

type UDPWriter struct {
	mu      sync.Mutex
	conn    *net.UDPConn
	timeout time.Duration
	frame   [classify.MaxPacketBytes]byte
}

func DialUDP(destination string, timeout time.Duration) (*UDPWriter, error) {
	address, err := loopbackAddress(destination, false)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 || timeout > time.Second {
		return nil, fmt.Errorf("UDP write timeout must be positive and at most one second")
	}
	conn, err := net.DialUDP("udp", nil, address)
	if err != nil {
		return nil, err
	}
	return &UDPWriter{conn: conn, timeout: timeout}, nil
}

func (w *UDPWriter) Send(ctx context.Context, packet classify.PacketEnvelope) LinkFeedback {
	w.mu.Lock()
	defer w.mu.Unlock()
	at := time.Now()
	if ctx.Err() != nil {
		return LinkFeedback{Status: Retryable, Reason: "context-canceled", At: at}
	}
	frame, err := Encode(packet, w.frame[:0])
	if err != nil {
		return LinkFeedback{Status: Rejected, Reason: "invalid-frame", At: at}
	}
	deadline := at.Add(w.timeout)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	if err := w.conn.SetWriteDeadline(deadline); err != nil {
		return LinkFeedback{Status: Rejected, Reason: "socket-closed", At: at}
	}
	n, err := w.conn.Write(frame)
	at = time.Now()
	if err == nil && n == len(frame) {
		return LinkFeedback{Status: Accepted, Bytes: n, At: at}
	}
	if n != 0 {
		return LinkFeedback{Status: Rejected, Bytes: n, Reason: "uncertain-write", At: at}
	}
	if errors.Is(err, net.ErrClosed) {
		return LinkFeedback{Status: Rejected, Reason: "socket-closed", At: at}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return LinkFeedback{Status: Retryable, Reason: "write-timeout", At: at}
	}
	if cause, ok := err.(net.Error); ok && cause.Timeout() {
		return LinkFeedback{Status: Retryable, Reason: "write-timeout", At: at}
	}
	return LinkFeedback{Status: Retryable, Reason: "write-failed", At: at}
}

func (w *UDPWriter) Close() error {
	return w.conn.Close()
}

type UDPReader struct {
	conn    *net.UDPConn
	running atomic.Bool
}

func ListenUDP(address string) (*UDPReader, error) {
	addr, err := loopbackAddress(address, true)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	if err := conn.SetReadBuffer(1 << 20); err != nil {
		conn.Close()
		return nil, fmt.Errorf("set UDP receive buffer: %w", err)
	}
	return &UDPReader{conn: conn}, nil
}

func (r *UDPReader) Addr() string {
	return r.conn.LocalAddr().String()
}

func (r *UDPReader) Close() error {
	return r.conn.Close()
}

type ReceiveEvent struct {
	Packet classify.PacketEnvelope
	At     time.Time
	Bytes  int
	Peer   string
	Err    error
}

// Read serves one receive loop. The callback may stop it by returning false;
// the payload is valid until that callback returns.
func (r *UDPReader) Read(ctx context.Context, handle func(ReceiveEvent) bool) error {
	if !r.running.CompareAndSwap(false, true) {
		return fmt.Errorf("UDP read loop already running")
	}
	defer r.running.Store(false)
	var buffer [classify.MaxPacketBytes + 1]byte
	if err := r.conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	ended := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = r.conn.SetReadDeadline(time.Now())
		close(ended)
	})
	defer func() {
		if !stop() {
			<-ended
		}
	}()
	for ctx.Err() == nil {
		n, peer, err := r.conn.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		event := ReceiveEvent{At: time.Now(), Bytes: n, Peer: peer.String()}
		event.Packet, event.Err = Decode(buffer[:n])
		if !handle(event) {
			return nil
		}
	}
	return ctx.Err()
}
