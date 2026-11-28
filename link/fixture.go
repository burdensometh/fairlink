package link

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"fairlink/classify"
)

const (
	MaxFixtureFrames = 100_000
	maxRecordLine    = 2*MaxWireBytes + 64

	// FixtureHeaderV1 heads a fixture whose records are all v1 frames.
	FixtureHeaderV1 = "fairlink-frames-v1"
	// FixtureHeaderV2 heads a fixture that may mix v1 and CRC32C v2 frames.
	// Each data line remains one complete datagram in its own wire version.
	FixtureHeaderV2 = "fairlink-frames-v2"
)

// ReadFixture reads a wire fixture in either header format and returns the
// complete frames, preserving each record's version, payload and wire bytes.
func ReadFixture(reader io.Reader) ([]Frame, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, maxRecordLine+1), maxRecordLine+1)
	var frames []Frame
	line := 0
	header := ""
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if line == 1 {
			if text != FixtureHeaderV1 && text != FixtureHeaderV2 {
				return nil, fmt.Errorf("fixture header must be %s or %s", FixtureHeaderV1, FixtureHeaderV2)
			}
			header = text
			continue
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if len(frames) >= MaxFixtureFrames {
			return nil, fmt.Errorf("fixture exceeds %d frames", MaxFixtureFrames)
		}
		wire, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("fixture line %d: %w", line, err)
		}
		frame, err := DecodeFrame(wire)
		if err != nil {
			return nil, fmt.Errorf("fixture line %d: %w", line, err)
		}
		if header == FixtureHeaderV1 && frame.Version != WireVersion1 {
			return nil, fmt.Errorf("fixture line %d: %s fixture may only contain v1 frames", line, FixtureHeaderV1)
		}
		frames = append(frames, frame)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("fixture line %d: %w", line+1, err)
	}
	if line == 0 {
		return nil, fmt.Errorf("empty wire fixture")
	}
	return frames, nil
}

// ReadEnvelopes reads a fixture and returns the decoded envelopes. It keeps
// the envelope-based surface for callers that classify without re-sending the
// wire bytes.
func ReadEnvelopes(reader io.Reader) ([]classify.PacketEnvelope, error) {
	frames, err := ReadFixture(reader)
	if err != nil {
		return nil, err
	}
	packets := make([]classify.PacketEnvelope, len(frames))
	for index, frame := range frames {
		packets[index] = frame.PacketEnvelope
	}
	return packets, nil
}

type FixtureWriter struct {
	writer *bufio.Writer
	header string
	count  int
	closed bool
	err    error
}

// NewFixtureWriter writes a v1-only fixture. Appending a v2 frame fails so a
// reader that trusts the v1 header never encounters a CRC-trailer record.
func NewFixtureWriter(writer io.Writer) *FixtureWriter {
	output := &FixtureWriter{writer: bufio.NewWriter(writer), header: FixtureHeaderV1}
	_, output.err = output.writer.WriteString(FixtureHeaderV1 + "\n")
	return output
}

// NewMixedFixtureWriter writes a fixture capable of holding v1 and v2 frames
// in their original wire form.
func NewMixedFixtureWriter(writer io.Writer) *FixtureWriter {
	output := &FixtureWriter{writer: bufio.NewWriter(writer), header: FixtureHeaderV2}
	_, output.err = output.writer.WriteString(FixtureHeaderV2 + "\n")
	return output
}

// Append encodes an envelope as a v1 frame, matching the historical fixture
// layout.
func (w *FixtureWriter) Append(packet classify.PacketEnvelope) error {
	frame, err := V1Frame(packet)
	if err != nil {
		return err
	}
	return w.AppendFrame(frame)
}

// AppendFrame writes the frame's complete wire bytes, retaining its version
// and payload. A v1-only fixture rejects v2 frames.
func (w *FixtureWriter) AppendFrame(frame Frame) error {
	if w.closed {
		return fmt.Errorf("fixture writer is closed")
	}
	if w.err != nil {
		return w.err
	}
	if w.count == MaxFixtureFrames {
		return fmt.Errorf("fixture exceeds %d frames", MaxFixtureFrames)
	}
	if err := frame.Validate(); err != nil {
		return err
	}
	if w.header == FixtureHeaderV1 && frame.Version != WireVersion1 {
		return fmt.Errorf("%s fixture cannot hold a v%d frame; use a mixed fixture", FixtureHeaderV1, frame.Version)
	}
	wire, err := frameBytes(frame)
	if err != nil {
		return err
	}
	var encoded [2*MaxWireBytes + 1]byte
	length := hex.Encode(encoded[:], wire)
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

// Inject sends complete frames, preserving the version each frame carries.
// Every feedback byte count is normalized against that frame's real wire
// size.
func Inject(ctx context.Context, sender Sender, frames []Frame, spacing time.Duration) (Injection, error) {
	var result Injection
	if sender == nil || spacing < 0 || spacing > time.Second {
		return result, fmt.Errorf("invalid injection sender or spacing")
	}
	for i, frame := range frames {
		if i > 0 && spacing > 0 {
			if err := wait(ctx, spacing); err != nil {
				return result, err
			}
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		result.Attempted++
		feedback := sender.Send(ctx, frame).Normalize(frame.Size())
		if err := feedback.Err(); err != nil {
			return result, fmt.Errorf("inject %s/%d: %w", frame.Flow, frame.Sequence, err)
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
