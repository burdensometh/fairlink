package link

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"fairlink/classify"
)

type UDPWriter struct {
	mu      sync.Mutex
	conn    *net.UDPConn
	timeout time.Duration
	frame   [classify.MaxPacketBytes]byte
	oob     [64]byte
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
	// A zero codepoint uses the ordinary write so the socket default TOS is
	// left untouched. A nonzero class mark applies an IP_TOS ancillary message
	// to this datagram only, so interleaved classes and retries keep the value
	// snapshotted at enqueue time without mutating shared socket state.
	var n int
	if packet.EgressDSCP == 0 {
		n, err = w.conn.Write(frame)
	} else {
		n, _, err = w.conn.WriteMsgUDP(frame, w.tosControl(packet.EgressDSCP), nil)
	}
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

// tosControl encodes the IPv4 TOS byte (DSCP in its high six bits, ECN zero)
// as an IP_TOS ancillary message scoped to a single datagram.
func (w *UDPWriter) tosControl(dscp uint8) []byte {
	buffer := w.oob[:syscall.CmsgSpace(4)]
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	header.Level = syscall.IPPROTO_IP
	header.Type = syscall.IP_TOS
	header.SetLen(syscall.CmsgLen(4))
	binary.NativeEndian.PutUint32(buffer[syscall.CmsgLen(0):], uint32(dscp)<<2)
	return buffer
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
	config := net.ListenConfig{Control: func(network, target string, raw syscall.RawConn) error {
		var controlErr error
		if err := raw.Control(func(fd uintptr) {
			controlErr = enableReceiveTOS(fd)
		}); err != nil {
			return err
		}
		return controlErr
	}}
	conn, err := config.ListenPacket(context.Background(), "udp", addr.String())
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("listener for %q is not a UDP socket", address)
	}
	if err := udpConn.SetReadBuffer(1 << 20); err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("set UDP receive buffer: %w", err)
	}
	return &UDPReader{conn: udpConn}, nil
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
	// TOS is the full IPv4 type-of-service byte observed on arrival, and DSCP
	// its high six bits. Both are zero for the default, unmarked service.
	TOS  uint8
	DSCP uint8
	Err  error
}

// Read serves one receive loop. The callback may stop it by returning false;
// the payload is valid until that callback returns.
func (r *UDPReader) Read(ctx context.Context, handle func(ReceiveEvent) bool) error {
	if !r.running.CompareAndSwap(false, true) {
		return fmt.Errorf("UDP read loop already running")
	}
	defer r.running.Store(false)
	var buffer [classify.MaxPacketBytes + 1]byte
	var oob [64]byte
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
		n, oobn, _, peer, err := r.conn.ReadMsgUDPAddrPort(buffer[:], oob[:])
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		var tos uint8
		if oobn > 0 {
			tos = parseReceivedTOS(oob[:oobn])
		}
		event := ReceiveEvent{At: time.Now(), Bytes: n, Peer: peer.String(), TOS: tos, DSCP: tos >> 2}
		event.Packet, event.Err = Decode(buffer[:n])
		if !handle(event) {
			return nil
		}
	}
	return ctx.Err()
}
