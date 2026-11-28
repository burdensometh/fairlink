package link

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"unicode"

	"fairlink/classify"
)

// FixtureIndex records the file position of every validated data record in a
// wire fixture. It retains record positions rather than payloads, so a replay
// that selects a few records uses memory proportional to that window instead
// of the whole fixture.
type FixtureIndex struct {
	spans []fixtureSpan
}

type fixtureSpan struct {
	offset int64 // byte offset of the record's hex text
	length int32 // hex text length in bytes
}

// IndexFixture validates a wire fixture exactly like ReadFixture but keeps
// only where each record sits. Every line is checked, so a corrupt record is
// reported even when no replay action refers to it.
func IndexFixture(reader io.Reader) (FixtureIndex, error) {
	lines := newFixtureLines(reader)
	index := FixtureIndex{}
	frame := make([]byte, maxRecordLine/2)
	line := 0
	for {
		token, offset, err := lines.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return FixtureIndex{}, fmt.Errorf("fixture line %d: %w", line+1, err)
		}
		line++
		lead := len(token) - len(bytes.TrimLeftFunc(token, unicode.IsSpace))
		text := bytes.TrimRightFunc(token[lead:], unicode.IsSpace)
		if line == 1 {
			if string(text) != fixtureHeader {
				return FixtureIndex{}, fmt.Errorf("fixture header must be %s", fixtureHeader)
			}
			continue
		}
		if len(text) == 0 || text[0] == '#' {
			continue
		}
		if len(index.spans) >= MaxFixtureFrames {
			return FixtureIndex{}, fmt.Errorf("fixture exceeds %d frames", MaxFixtureFrames)
		}
		decoded, err := hex.Decode(frame, text)
		if err != nil {
			return FixtureIndex{}, fmt.Errorf("fixture line %d: %w", line, err)
		}
		if _, err := Decode(frame[:decoded]); err != nil {
			return FixtureIndex{}, fmt.Errorf("fixture line %d: %w", line, err)
		}
		index.spans = append(index.spans, fixtureSpan{offset: offset + int64(lead), length: int32(len(text))})
	}
	if line == 0 {
		return FixtureIndex{}, fmt.Errorf("empty wire fixture")
	}
	return index, nil
}

// Len is the number of data records in the fixture.
func (ix FixtureIndex) Len() int {
	return len(ix.spans)
}

// Source binds an index to the fixture it was built from. The reader must
// stay open while frames are requested.
func (ix FixtureIndex) Source(reader io.ReaderAt) FixtureSource {
	return FixtureSource{index: ix, reader: reader}
}

// FixtureSource re-reads frames from an indexed fixture on demand, in any
// order and as often as needed, which is the frame source contract
// control.Replay consumes.
type FixtureSource struct {
	index  FixtureIndex
	reader io.ReaderAt
}

// Len is the number of data records in the fixture.
func (s FixtureSource) Len() int {
	return s.index.Len()
}

// At decodes the frame ReadFixture would return at the same zero-based index.
// The returned packet owns its freshly decoded payload.
func (s FixtureSource) At(index int) (classify.PacketEnvelope, error) {
	if index < 0 || index >= len(s.index.spans) {
		return classify.PacketEnvelope{}, fmt.Errorf("fixture frame %d is outside the fixture", index)
	}
	span := s.index.spans[index]
	text := make([]byte, span.length)
	if _, err := s.reader.ReadAt(text, span.offset); err != nil {
		return classify.PacketEnvelope{}, fmt.Errorf("read fixture frame %d: %w", index, err)
	}
	frame := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(frame, text); err != nil {
		return classify.PacketEnvelope{}, fmt.Errorf("read fixture frame %d: %w", index, err)
	}
	packet, err := Decode(frame)
	if err != nil {
		return classify.PacketEnvelope{}, fmt.Errorf("read fixture frame %d: %w", index, err)
	}
	return packet, nil
}
