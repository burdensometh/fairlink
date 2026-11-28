package link

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"

	"fairlink/classify"
)

type FixtureSummary struct {
	Volume   FixtureVolume `json:"volume"`
	V1Frames int           `json:"v1_frames"`
	V2Frames int           `json:"v2_frames"`
	Smallest int           `json:"smallest_frame"`
	Largest  int           `json:"largest_frame"`
	Marks    []MarkVolume  `json:"marks"`
	Digest   string        `json:"sha256"`
}

type MarkVolume struct {
	Mark    classify.Mark `json:"mark"`
	Packets int           `json:"packets"`
	Bytes   int           `json:"bytes"`
}

// Describe fingerprints decoded wire records in order, using each frame's
// complete forwarded bytes and retaining its version. A length prefix per
// record keeps the digest independent of text case and line separators.
func Describe(frames []Frame) (FixtureSummary, error) {
	summary := FixtureSummary{Volume: FixtureVolume{Streams: []StreamVolume{}}, Marks: []MarkVolume{}}
	hash := sha256.New()
	streams := make(map[string]StreamVolume)
	var markStats [classify.MaxMark + 1]MarkVolume
	var length [2]byte
	for index, frame := range frames {
		if err := frame.Validate(); err != nil {
			return FixtureSummary{}, fmt.Errorf("frame %d: %w", index+1, err)
		}
		wire, err := frameBytes(frame)
		if err != nil {
			return FixtureSummary{}, fmt.Errorf("frame %d: %w", index+1, err)
		}
		bytes := len(wire)
		binary.BigEndian.PutUint16(length[:], uint16(bytes))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(wire)
		if index == 0 {
			summary.Smallest = bytes
		}
		summary.Smallest = min(summary.Smallest, bytes)
		summary.Largest = max(summary.Largest, bytes)
		switch frame.Version {
		case WireVersion1:
			summary.V1Frames++
		case WireVersion2:
			summary.V2Frames++
		}
		summary.Volume.Packets++
		summary.Volume.Bytes += bytes
		packet := frame.PacketEnvelope
		if _, found := streams[packet.Flow]; !found && len(streams) >= MaxProbeFlows {
			return FixtureSummary{}, fmt.Errorf("fixture has more than %d distinct flows", MaxProbeFlows)
		}
		stream := streams[packet.Flow]
		if stream.Packets == 0 {
			stream.Flow = packet.Flow
			stream.First = packet.Sequence
		}
		stream.Packets++
		stream.Bytes += bytes
		stream.Last = packet.Sequence
		streams[packet.Flow] = stream
		stats := &markStats[packet.Mark]
		stats.Mark = packet.Mark
		stats.Packets++
		stats.Bytes += bytes
	}
	for _, stream := range streams {
		summary.Volume.Streams = append(summary.Volume.Streams, stream)
	}
	sort.Slice(summary.Volume.Streams, func(i, j int) bool { return summary.Volume.Streams[i].Flow < summary.Volume.Streams[j].Flow })
	for _, stats := range markStats {
		if stats.Packets != 0 {
			summary.Marks = append(summary.Marks, stats)
		}
	}
	summary.Digest = hex.EncodeToString(hash.Sum(nil))
	return summary, nil
}
