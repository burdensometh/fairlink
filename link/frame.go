package link

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"

	"fairlink/classify"
)

const (
	WireVersion1 = 1
	WireVersion2 = 2
	// CRCBytes is the trailing CRC32C (Castagnoli) checksum carried by v2 frames.
	CRCBytes = 4
)

// MaxWireBytes is the largest complete datagram Fairlink accepts, including
// the v2 CRC32C trailer.
const MaxWireBytes = classify.HeaderBytes + 32 + classify.MaxBodyBytes + CRCBytes

var (
	magic = [4]byte{'F', 'L', 'N', 'K'}

	crc32CTable = crc32.MakeTable(crc32.Castagnoli)

	ErrFrame        = errors.New("invalid Fairlink frame")
	ErrFrameCRC     = errors.New("invalid Fairlink v2 frame: CRC32C mismatch")
	ErrFrameVersion = errors.New("unsupported Fairlink frame version")
)

// Frame is the unit that travels through the service. It embeds the decoded
// envelope used for classification and keeps the exact wire bytes so a
// datagram is forwarded byte-for-byte in the version in which it arrived.
type Frame struct {
	classify.PacketEnvelope
	Version uint8
	// Wire is the complete datagram as received (or encoded), and its length
	// is what pacing, queue and send byte accounting charge.
	Wire []byte
}

// Size reports the number of bytes that would actually be forwarded: the
// complete wire frame, including the header, flow identifier and any v2
// CRC32C trailer.
func (f Frame) Size() int {
	if len(f.Wire) != 0 {
		return len(f.Wire)
	}
	return f.PacketEnvelope.Size()
}

// Clone returns an independent copy of the frame, including its wire bytes.
func (f Frame) Clone() Frame {
	clone := f
	clone.PacketEnvelope = f.PacketEnvelope.Clone()
	if f.Wire != nil {
		clone.Wire = append([]byte(nil), f.Wire...)
	}
	return clone
}

// Validate checks the decoded envelope and the version-specific wire size.
func (f Frame) Validate() error {
	if err := f.PacketEnvelope.Validate(); err != nil {
		return err
	}
	switch f.Version {
	case WireVersion1:
		if len(f.Wire) != 0 && len(f.Wire) != f.PacketEnvelope.Size() {
			return fmt.Errorf("%w: v1 wire length %d does not match envelope", ErrFrame, len(f.Wire))
		}
	case WireVersion2:
		expected := f.PacketEnvelope.Size() + CRCBytes
		if len(f.Wire) != expected {
			return fmt.Errorf("%w: v2 wire length %d does not match envelope", ErrFrame, len(f.Wire))
		}
	default:
		return fmt.Errorf("%w: %d", ErrFrameVersion, f.Version)
	}
	return nil
}

// V1Frame encodes an envelope as a version 1 frame, preserving the historical
// wire layout without a CRC trailer.
func V1Frame(packet classify.PacketEnvelope) (Frame, error) {
	if err := packet.Validate(); err != nil {
		return Frame{}, err
	}
	wire := make([]byte, 0, packet.Size())
	wire, err := Encode(packet, wire)
	if err != nil {
		return Frame{}, err
	}
	return Frame{PacketEnvelope: packet, Version: WireVersion1, Wire: wire}, nil
}

// V2Frame encodes an envelope as a version 2 frame, appending the CRC32C
// checksum of every preceding byte.
func V2Frame(packet classify.PacketEnvelope) (Frame, error) {
	if err := packet.Validate(); err != nil {
		return Frame{}, err
	}
	wire := make([]byte, 0, packet.Size()+CRCBytes)
	wire, err := encodeHeader(packet, WireVersion2, wire)
	if err != nil {
		return Frame{}, err
	}
	wire = appendCRC(wire)
	frame := Frame{PacketEnvelope: packet, Version: WireVersion2, Wire: wire}
	return frame, frame.Validate()
}

func appendCRC(wire []byte) []byte {
	checksum := crc32.Checksum(wire, crc32CTable)
	return binary.BigEndian.AppendUint32(wire, checksum)
}

func encodeHeader(packet classify.PacketEnvelope, version uint8, dst []byte) ([]byte, error) {
	offset := len(dst)
	dst = append(dst, make([]byte, classify.HeaderBytes)...)
	header := dst[offset:]
	copy(header, magic[:])
	header[4] = version
	header[5] = byte(len(packet.Flow))
	header[6] = byte(packet.Mark)
	binary.BigEndian.PutUint64(header[8:], packet.Sequence)
	dst = append(dst, packet.Flow...)
	dst = append(dst, packet.Body...)
	return dst, nil
}

// Encode keeps the historical v1-only signature for callers that work with
// plain envelopes. New data-path code should use V1Frame/V2Frame.
func Encode(packet classify.PacketEnvelope, dst []byte) ([]byte, error) {
	if err := packet.Validate(); err != nil {
		return nil, err
	}
	return encodeHeader(packet, WireVersion1, dst)
}

// Decode keeps the historical v1-only signature and returns the envelope for
// a v1 datagram. A v2 or otherwise non-v1 frame is rejected.
func Decode(frame []byte) (classify.PacketEnvelope, error) {
	decoded, err := DecodeFrame(frame)
	if err != nil {
		return classify.PacketEnvelope{}, err
	}
	if decoded.Version != WireVersion1 {
		return classify.PacketEnvelope{}, fmt.Errorf("%w: expected v1 datagram, got v%d", ErrFrame, decoded.Version)
	}
	return decoded.PacketEnvelope, nil
}

// DecodeFrame parses either a v1 frame or a CRC32C-protected v2 frame. A v2
// checksum failure is reported as ErrFrameCRC before any classification can
// happen, while every other structural problem is ErrFrame.
func DecodeFrame(frame []byte) (Frame, error) {
	if len(frame) < classify.HeaderBytes || len(frame) > MaxWireBytes {
		return Frame{}, fmt.Errorf("%w: datagram length %d", ErrFrame, len(frame))
	}
	if [4]byte(frame[:4]) != magic || frame[7] != 0 {
		return Frame{}, fmt.Errorf("%w: magic or reserved byte", ErrFrame)
	}
	version := frame[4]
	switch version {
	case WireVersion1, WireVersion2:
	default:
		return Frame{}, fmt.Errorf("%w: %d", ErrFrameVersion, version)
	}
	end := classify.HeaderBytes + int(frame[5])
	if end > len(frame) {
		return Frame{}, fmt.Errorf("%w: truncated flow identifier", ErrFrame)
	}
	packet := classify.PacketEnvelope{
		Flow:     string(frame[classify.HeaderBytes:end]),
		Sequence: binary.BigEndian.Uint64(frame[8:classify.HeaderBytes]),
		Mark:     classify.Mark(frame[6]),
		Body:     frame[end:],
	}
	if version == WireVersion2 {
		if len(frame) < end+CRCBytes {
			return Frame{}, fmt.Errorf("%w: truncated CRC32C trailer", ErrFrame)
		}
		stored := binary.BigEndian.Uint32(frame[len(frame)-CRCBytes:])
		actual := crc32.Checksum(frame[:len(frame)-CRCBytes], crc32CTable)
		if stored != actual {
			return Frame{}, ErrFrameCRC
		}
		packet.Body = frame[end : len(frame)-CRCBytes]
	}
	if err := packet.Validate(); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	decoded := Frame{PacketEnvelope: packet, Version: version, Wire: frame}
	if err := decoded.Validate(); err != nil {
		return Frame{}, err
	}
	return decoded, nil
}
