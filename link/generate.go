package link

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"

	"fairlink/classify"
)

const (
	PlanVersion    = 1
	MaxPlanBytes   = 128 << 10
	MaxPlanStreams = 256
)

type StreamPlan struct {
	Flow          string        `json:"flow"`
	FirstSequence uint64        `json:"first_sequence"`
	Count         int           `json:"count"`
	Mark          classify.Mark `json:"mark"`
	PayloadBytes  int           `json:"payload_bytes"`
}

type TrafficPlan struct {
	// EncodeVersion selects the wire format for generated frames: 1 (the
	// default) or 2 (CRC32C-trailer frames).
	Version       int          `json:"version"`
	EncodeVersion uint8        `json:"encode_version,omitempty"`
	Seed          uint64       `json:"seed"`
	Streams       []StreamPlan `json:"streams"`
}

func ReadPlan(reader io.Reader) (TrafficPlan, error) {
	var plan TrafficPlan
	payload, err := io.ReadAll(io.LimitReader(reader, MaxPlanBytes+1))
	if err != nil {
		return plan, err
	}
	if len(payload) > MaxPlanBytes {
		return plan, fmt.Errorf("traffic plan exceeds %d bytes", MaxPlanBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return plan, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return plan, fmt.Errorf("traffic plan must contain exactly one JSON document")
	}
	_, err = plan.totalFrames()
	return plan, err
}

func (p TrafficPlan) wireVersion() (uint8, error) {
	switch p.EncodeVersion {
	case 0, WireVersion1:
		return WireVersion1, nil
	case WireVersion2:
		return WireVersion2, nil
	default:
		return 0, fmt.Errorf("encode_version must be 1 or 2")
	}
}

func (p TrafficPlan) totalFrames() (int, error) {
	if p.Version != PlanVersion || len(p.Streams) == 0 || len(p.Streams) > MaxPlanStreams {
		return 0, fmt.Errorf("plan must be version 1 and contain 1–%d streams", MaxPlanStreams)
	}
	if _, err := p.wireVersion(); err != nil {
		return 0, err
	}
	names := make(map[string]struct{}, len(p.Streams))
	total := 0
	for index, stream := range p.Streams {
		if !classify.ValidName(stream.Flow) || stream.Mark > classify.MaxMark ||
			stream.PayloadBytes < 0 || stream.PayloadBytes > classify.MaxBodyBytes {
			return 0, fmt.Errorf("stream %d has an invalid flow, mark or payload size", index+1)
		}
		if stream.Count <= 0 || stream.Count > MaxFixtureFrames-total {
			return 0, fmt.Errorf("stream %q count exceeds available fixture capacity", stream.Flow)
		}
		if uint64(stream.Count-1) > math.MaxUint64-stream.FirstSequence {
			return 0, fmt.Errorf("stream %q exhausts sequence numbers", stream.Flow)
		}
		if _, found := names[stream.Flow]; found {
			return 0, fmt.Errorf("flow %q appears in more than one stream", stream.Flow)
		}
		names[stream.Flow] = struct{}{}
		total += stream.Count
	}
	return total, nil
}

type StreamVolume struct {
	Flow    string `json:"flow"`
	Packets int    `json:"packets"`
	Bytes   int    `json:"bytes"`
	First   uint64 `json:"first_sequence"`
	Last    uint64 `json:"last_sequence"`
}

type FixtureVolume struct {
	Packets int            `json:"packets"`
	Bytes   int            `json:"bytes"`
	Streams []StreamVolume `json:"streams"`
}

type streamState struct {
	plan      StreamPlan
	generated int
	rng       uint64
}

func newStream(plan StreamPlan, seed uint64) streamState {
	// FNV-1a on the stream name keeps another stream's traffic from changing
	// this stream's payload sequence when a mix is adjusted.
	hash := uint64(14695981039346656037)
	for i := range len(plan.Flow) {
		hash ^= uint64(plan.Flow[i])
		hash *= 1099511628211
	}
	state := streamState{plan: plan, rng: seed ^ hash}
	if state.rng == 0 {
		state.rng = 1
	}
	return state
}

func (s *streamState) packet(body []byte) classify.PacketEnvelope {
	for i := range body {
		s.rng ^= s.rng << 13
		s.rng ^= s.rng >> 7
		s.rng ^= s.rng << 17
		body[i] = byte(s.rng >> 56)
	}
	packet := classify.PacketEnvelope{
		Flow: s.plan.Flow, Sequence: s.plan.FirstSequence + uint64(s.generated),
		Mark: s.plan.Mark, Body: body,
	}
	s.generated++
	return packet
}

// Generate writes entire datagrams in stream order, one per active stream
// each pass. The v1 algorithm and seed make the payload bytes
// byte-reproducible; wire accounting uses each frame's real forwarded size.
func Generate(ctx context.Context, plan TrafficPlan, writer *FixtureWriter) (FixtureVolume, error) {
	total, err := plan.totalFrames()
	if err != nil {
		return FixtureVolume{}, err
	}
	if writer == nil {
		return FixtureVolume{}, fmt.Errorf("fixture writer is required")
	}
	version, err := plan.wireVersion()
	if err != nil {
		return FixtureVolume{}, err
	}
	states := make([]streamState, 0, len(plan.Streams))
	active := make([]int, 0, len(plan.Streams))
	result := FixtureVolume{Streams: make([]StreamVolume, len(plan.Streams))}
	for index, stream := range plan.Streams {
		states = append(states, newStream(stream, plan.Seed))
		active = append(active, index)
		result.Streams[index] = StreamVolume{Flow: stream.Flow, First: stream.FirstSequence}
	}
	var body [classify.MaxBodyBytes]byte
	for result.Packets < total {
		next := active[:0]
		for _, index := range active {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			state := &states[index]
			envelope := state.packet(body[:state.plan.PayloadBytes])
			frame, err := encodePlannedFrame(envelope, version)
			if err != nil {
				return result, err
			}
			if err := writer.AppendFrame(frame); err != nil {
				return result, err
			}
			stream := &result.Streams[index]
			stream.Packets++
			stream.Last = envelope.Sequence
			stream.Bytes += frame.Size()
			result.Packets++
			result.Bytes += frame.Size()
			if state.generated < state.plan.Count {
				next = append(next, index)
			}
		}
		active = next
	}
	return result, nil
}

func encodePlannedFrame(envelope classify.PacketEnvelope, version uint8) (Frame, error) {
	if version == WireVersion2 {
		return V2Frame(envelope)
	}
	return V1Frame(envelope)
}
