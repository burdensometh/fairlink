package link

import (
	"encoding/binary"
	"errors"
	"fmt"

	"fairlink/classify"
)

const WireVersion = 1

var (
	magic    = [4]byte{'F', 'L', 'N', 'K'}
	ErrFrame = errors.New("invalid Fairlink v1 frame")
)

func Encode(packet classify.PacketEnvelope, dst []byte) ([]byte, error) {
	if err := packet.Validate(); err != nil {
		return nil, err
	}
	offset := len(dst)
	dst = append(dst, make([]byte, classify.HeaderBytes)...)
	header := dst[offset:]
	copy(header, magic[:])
	header[4] = WireVersion
	header[5] = byte(len(packet.Flow))
	header[6] = byte(packet.Mark)
	binary.BigEndian.PutUint64(header[8:], packet.Sequence)
	dst = append(dst, packet.Flow...)
	dst = append(dst, packet.Body...)
	return dst, nil
}

// Decode borrows the payload slice. A receiver must finish handling the
// envelope before reusing its receive buffer.
func Decode(frame []byte) (classify.PacketEnvelope, error) {
	if len(frame) < classify.HeaderBytes || len(frame) > classify.MaxPacketBytes {
		return classify.PacketEnvelope{}, fmt.Errorf("%w: datagram length %d", ErrFrame, len(frame))
	}
	if [4]byte(frame[:4]) != magic || frame[4] != WireVersion || frame[7] != 0 {
		return classify.PacketEnvelope{}, fmt.Errorf("%w: magic, version or reserved byte", ErrFrame)
	}
	end := classify.HeaderBytes + int(frame[5])
	if end > len(frame) {
		return classify.PacketEnvelope{}, fmt.Errorf("%w: truncated flow identifier", ErrFrame)
	}
	packet := classify.PacketEnvelope{
		Flow:     string(frame[classify.HeaderBytes:end]),
		Sequence: binary.BigEndian.Uint64(frame[8:classify.HeaderBytes]),
		Mark:     classify.Mark(frame[6]),
		Body:     frame[end:],
	}
	if err := packet.Validate(); err != nil {
		return classify.PacketEnvelope{}, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	return packet, nil
}
