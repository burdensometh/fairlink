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

// Describe fingerprints decoded wire records in order. A length prefix per
// record keeps the digest independent of text case and line separators.
func Describe(packets []classify.PacketEnvelope) (FixtureSummary, error) {
	summary := FixtureSummary{Volume: FixtureVolume{Streams: []StreamVolume{}}, Marks: []MarkVolume{}}
	hash := sha256.New()
	streams := make(map[string]StreamVolume)
	var markStats [classify.MaxMark + 1]MarkVolume
	var length [2]byte
	var frame [classify.MaxPacketBytes]byte
	for index, packet := range packets {
		wire, err := Encode(packet, frame[:0])
		if err != nil {
			return FixtureSummary{}, fmt.Errorf("packet %d: %w", index+1, err)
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
		summary.Volume.Packets++
		summary.Volume.Bytes += bytes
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
	sort.Slice(summary.Volume.Streams, func(i, j int) bool {
		return summary.Volume.Streams[i].Flow < summary.Volume.Streams[j].Flow
	})
	for _, stats := range markStats {
		if stats.Packets != 0 {
			summary.Marks = append(summary.Marks, stats)
		}
	}
	summary.Digest = hex.EncodeToString(hash.Sum(nil))
	return summary, nil
}
