package link

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"fairlink/classify"
)

const (
	MaxFixtureFrames = 100_000
	maxRecordLine    = 2*classify.MaxPacketBytes + 64
	fixtureHeader    = "fairlink-frames-v1"
)

// fixtureLines iterates the raw lines of a wire fixture the same way a
// bufio.Scanner does — splitting on newlines, dropping a trailing carriage
// return and capping line length — while tracking the byte offset where each
// raw line starts, so records can be re-read later.
type fixtureLines struct {
	reader  *bufio.Reader
	offset  int64 // start offset of the next line
	pending error // read error to deliver after a final unterminated line
}

func newFixtureLines(reader io.Reader) *fixtureLines {
	return &fixtureLines{reader: bufio.NewReaderSize(reader, maxRecordLine+1)}
}

// next returns the next line without its newline and the byte offset where
// the raw line starts. Errors match bufio.Scanner: bufio.ErrTooLong when a
// line exceeds maxRecordLine, otherwise the underlying read error.
func (l *fixtureLines) next() ([]byte, int64, error) {
	if l.pending != nil {
		err := l.pending
		l.pending = nil
		return nil, 0, err
	}
	offset := l.offset
	raw, err := l.reader.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		// The buffer holds maxRecordLine+1 bytes, so a line that does not fit
		// it is always over the record limit.
		return nil, 0, bufio.ErrTooLong
	case err != nil && !errors.Is(err, io.EOF):
		if len(raw) == 0 {
			return nil, 0, err
		}
		// A scanner delivers the final partial line before the read error.
		l.pending = err
	case errors.Is(err, io.EOF) && len(raw) == 0:
		return nil, 0, io.EOF
	}
	l.offset += int64(len(raw))
	line := raw
	if n := len(line); n > 0 && line[n-1] == '\n' {
		line = line[:n-1]
	}
	if len(line) > maxRecordLine {
		return nil, 0, bufio.ErrTooLong
	}
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return line, offset, nil
}

// ReadFixture reads a Fairlink wire fixture. Each data line represents one
// complete v1 UDP datagram including its original Fairlink header.
func ReadFixture(reader io.Reader) ([]classify.PacketEnvelope, error) {
	lines := newFixtureLines(reader)
	var packets []classify.PacketEnvelope
	line := 0
	for {
		token, _, err := lines.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("fixture line %d: %w", line+1, err)
		}
		line++
		text := strings.TrimSpace(string(token))
		if line == 1 {
			if text != fixtureHeader {
				return nil, fmt.Errorf("fixture header must be %s", fixtureHeader)
			}
			continue
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if len(packets) >= MaxFixtureFrames {
			return nil, fmt.Errorf("fixture exceeds %d frames", MaxFixtureFrames)
		}
		frame, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("fixture line %d: %w", line, err)
		}
		packet, err := Decode(frame)
		if err != nil {
			return nil, fmt.Errorf("fixture line %d: %w", line, err)
		}
		packets = append(packets, packet)
	}
	if line == 0 {
		return nil, fmt.Errorf("empty wire fixture")
	}
	return packets, nil
}

type FixtureWriter struct {
	writer *bufio.Writer
	count  int
	closed bool
	err    error
}

func NewFixtureWriter(writer io.Writer) *FixtureWriter {
	output := &FixtureWriter{writer: bufio.NewWriter(writer)}
	_, output.err = output.writer.WriteString(fixtureHeader + "\n")
	return output
}

func (w *FixtureWriter) Append(packet classify.PacketEnvelope) error {
	if w.closed {
		return fmt.Errorf("fixture writer is closed")
	}
	if w.err != nil {
		return w.err
	}
	if w.count == MaxFixtureFrames {
		return fmt.Errorf("fixture exceeds %d frames", MaxFixtureFrames)
	}
	var buffer [classify.MaxPacketBytes]byte
	frame, err := Encode(packet, buffer[:0])
	if err != nil {
		return err
	}
	var encoded [2*classify.MaxPacketBytes + 1]byte
	length := hex.Encode(encoded[:], frame)
	encoded[length] = '\n'
	_, w.err = w.writer.Write(encoded[:length+1])
	if w.err == nil {
		w.count++
	}
	return w.err
}

func (w *FixtureWriter) Close() error {
	if !w.closed {
		w.closed = true
		if w.err == nil {
			w.err = w.writer.Flush()
		}
	}
	return w.err
}

type Injection struct {
	Attempted uint64     `json:"attempted"`
	Written   uint64     `json:"written"`
	Bytes     uint64     `json:"bytes"`
	FirstAt   *time.Time `json:"first_at,omitempty"`
	LastAt    *time.Time `json:"last_at,omitempty"`
}

func Inject(ctx context.Context, sender Sender, packets []classify.PacketEnvelope, spacing time.Duration) (Injection, error) {
	var result Injection
	if sender == nil || spacing < 0 || spacing > time.Second {
		return result, fmt.Errorf("invalid injection sender or spacing")
	}
	for i, packet := range packets {
		if i > 0 && spacing > 0 {
			if err := wait(ctx, spacing); err != nil {
				return result, err
			}
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.Attempted++
		feedback := sender.Send(ctx, packet).Normalize(packet.Size())
		if err := feedback.Err(); err != nil {
			return result, fmt.Errorf("inject %s/%d: %w", packet.Flow, packet.Sequence, err)
		}
		at := feedback.At
		if result.FirstAt == nil {
			result.FirstAt = &at
		}
		result.LastAt = &at
		result.Written++
		result.Bytes += uint64(feedback.Bytes)
	}
	return result, nil
}

func wait(ctx context.Context, spacing time.Duration) error {
	timer := time.NewTimer(spacing)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
