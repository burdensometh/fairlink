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

// Send forwards the exact wire bytes of the frame, preserving the version in
// which the datagram arrived. A frame missing its wire representation is
// encoded on demand according to its declared version.
func (w *UDPWriter) Send(ctx context.Context, frame Frame) LinkFeedback {
	w.mu.Lock()
	defer w.mu.Unlock()
	at := time.Now()
	if ctx.Err() != nil {
		return LinkFeedback{Status: Retryable, Reason: "context-canceled", At: at}
	}
	wire, err := frameBytes(frame)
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
	n, err := w.conn.Write(wire)
	at = time.Now()
	if err == nil && n == len(wire) {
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

// frameBytes returns the complete datagram to put on the wire, encoding a
// frame whose Wire slice was not retained.
func frameBytes(frame Frame) ([]byte, error) {
	if len(frame.Wire) != 0 {
		if err := frame.Validate(); err != nil {
			return nil, err
		}
		return frame.Wire, nil
	}
	switch frame.Version {
	case 0, WireVersion1:
		encoded, err := V1Frame(frame.PacketEnvelope)
		if err != nil {
			return nil, err
		}
		return encoded.Wire, nil
	case WireVersion2:
		encoded, err := V2Frame(frame.PacketEnvelope)
		if err != nil {
			return nil, err
		}
		return encoded.Wire, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrFrameVersion, frame.Version)
	}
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
	Frame Frame
	At    time.Time
	Bytes int
	Peer  string
	Err   error
}

// Packet returns the decoded envelope together with the decode error. It
// preserves the historical ReceiveEvent surface for callers that only need
// the envelope; a v2 CRC failure remains visible through Err.
func (e ReceiveEvent) Packet() (classify.PacketEnvelope, error) {
	return e.Frame.PacketEnvelope, e.Err
}

// Read serves one receive loop. The callback may stop it by returning false;
// the payload is valid until that callback returns.
func (r *UDPReader) Read(ctx context.Context, handle func(ReceiveEvent) bool) error {
	if !r.running.CompareAndSwap(false, true) {
		return fmt.Errorf("UDP read loop already running")
	}
	defer r.running.Store(false)
	// One extra byte lets the loop distinguish an oversized datagram instead
	// of silently truncating it to the accepted maximum.
	var buffer [MaxWireBytes + 1]byte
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
		datagram := buffer[:n]
		event := ReceiveEvent{At: time.Now(), Bytes: n, Peer: peer.String()}
		event.Frame, event.Err = DecodeFrame(datagram)
		if !handle(event) {
			return nil
		}
	}
	return ctx.Err()
}
