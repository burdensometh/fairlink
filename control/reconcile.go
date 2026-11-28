package control

import (
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"fairlink/classify"
	"fairlink/link"
)

const MaxDiscrepancies = 64

type Discrepancy struct {
	Index   int    `json:"index"`
	Kind    string `json:"kind"`
	Details string `json:"details"`
}

type ReceivedClass struct {
	Class     string  `json:"class"`
	Matched   Volume  `json:"matched"`
	ByteShare float64 `json:"byte_share"`
}

type Reconciliation struct {
	Expected         Volume          `json:"expected"`
	Observed         Volume          `json:"observed"`
	Matched          Volume          `json:"matched"`
	ClassShares      []ReceivedClass `json:"class_shares"`
	SendSpanNanos    int64           `json:"send_span_ns"`
	ReceiveSpanNanos int64           `json:"receive_span_ns"`
	Discrepancies    []Discrepancy   `json:"discrepancies"`
	Omitted          int             `json:"omitted_discrepancies"`
}

func (r *Reconciliation) add(index int, kind, details string) {
	if len(r.Discrepancies) >= MaxDiscrepancies {
		r.Omitted++
		return
	}
	r.Discrepancies = append(r.Discrepancies, Discrepancy{Index: index, Kind: kind, Details: details})
}

func (r Reconciliation) Equal() bool {
	return len(r.Discrepancies) == 0 && r.Omitted == 0
}

// Reconcile compares append order in a complete send history with the
// independently received sequence. It accepts both wall and manual time.
func Reconcile(history HistoryPage, probe link.ProbeReport) (Reconciliation, error) {
	result := Reconciliation{
		Observed:      Volume{Packets: probe.Packets, Bytes: probe.Bytes},
		ClassShares:   []ReceivedClass{},
		Discrepancies: []Discrepancy{},
	}
	if history.Truncated || history.Cursor != history.Latest || history.Cursor != uint64(len(history.Events)) {
		return result, fmt.Errorf("send history must include every event from cursor zero")
	}
	if probe.OmittedEvents != 0 || probe.Packets != uint64(len(probe.Events)) {
		return result, fmt.Errorf("receive report must include every datagram observation")
	}
	if err := checkObservations(probe); err != nil {
		return result, err
	}
	if probe.Malformed > 0 {
		result.add(-1, "malformed", fmt.Sprintf("receiver reported %d malformed datagrams", probe.Malformed))
	}
	if probe.CRCFailures > 0 {
		result.add(-1, "crc-failure", fmt.Sprintf("receiver reported %d datagrams failing CRC32C", probe.CRCFailures))
	}

	type sent struct {
		packet *PacketEvent
		at     time.Time
	}
	sends := make([]sent, 0, len(history.Events))
	for index, event := range history.Events {
		if event.ID != uint64(index+1) {
			return result, fmt.Errorf("history event %d has unexpected cursor %d", index+1, event.ID)
		}
		if event.Kind != EventSend {
			continue
		}
		if event.Packet == nil || event.Feedback == nil || event.Feedback.Status != link.Accepted ||
			event.Packet.Bytes <= 0 || event.Packet.Bytes > link.MaxWireBytes ||
			event.Feedback.Bytes != event.Packet.Bytes || !validDigest(event.Packet.Digest) {
			return result, fmt.Errorf("history event %d has inconsistent send feedback", event.ID)
		}
		result.Expected.add(event.Packet.Bytes)
		sends = append(sends, sent{packet: event.Packet, at: event.At})
	}
	if len(sends) > 0 {
		result.SendSpanNanos = sends[len(sends)-1].at.Sub(sends[0].at).Nanoseconds()
	}
	if len(probe.Events) > 0 {
		result.ReceiveSpanNanos = probe.Events[len(probe.Events)-1].OffsetNS
	}
	if len(sends) != len(probe.Events) {
		result.add(-1, "packet-count", fmt.Sprintf("sender wrote %d, receiver saw %d", len(sends), len(probe.Events)))
	}
	if result.Expected.Bytes != result.Observed.Bytes {
		result.add(-1, "byte-count", fmt.Sprintf("sender wrote %d, receiver saw %d", result.Expected.Bytes, result.Observed.Bytes))
	}

	matchedByClass := make(map[string]Volume)
	for index := range min(len(sends), len(probe.Events)) {
		expected, observed := sends[index].packet, probe.Events[index]
		if !sameDatagram(expected, observed) {
			detail := fmt.Sprintf("sent %s/%d mark %d (%d bytes, payload %s), received %s/%d mark %d (%d bytes, payload %s)",
				expected.Flow, expected.Sequence, expected.Mark, expected.Bytes, expected.Digest,
				observed.Flow, observed.Sequence, observed.Mark, observed.Bytes, observed.Digest)
			result.add(index, "datagram", detail)
			continue
		}
		current := matchedByClass[expected.Class]
		current.add(observed.Bytes)
		matchedByClass[expected.Class] = current
		result.Matched.add(observed.Bytes)
	}

	for name, volume := range matchedByClass {
		result.ClassShares = append(result.ClassShares, ReceivedClass{
			Class: name, Matched: volume, ByteShare: float64(volume.Bytes) / float64(result.Matched.Bytes),
		})
	}
	sort.Slice(result.ClassShares, func(i, j int) bool {
		return result.ClassShares[i].Class < result.ClassShares[j].Class
	})
	return result, nil
}

func checkObservations(report link.ProbeReport) error {
	if len(report.Events) == 0 {
		if report.FirstAt != nil || report.LastAt != nil || report.Bytes != 0 {
			return fmt.Errorf("empty receive report contains traffic metadata")
		}
		return nil
	}
	first, last := report.Events[0].At, report.Events[len(report.Events)-1].At
	if report.FirstAt == nil || report.LastAt == nil || !first.Equal(*report.FirstAt) || !last.Equal(*report.LastAt) {
		return fmt.Errorf("receive times differ from the report summary")
	}
	var observedBytes uint64
	previousOffset := int64(0)
	for index, observation := range report.Events {
		if observation.Bytes < classify.HeaderBytes+len(observation.Flow) ||
			observation.Bytes > link.MaxWireBytes || observation.Mark > classify.MaxMark ||
			(observation.Version != link.WireVersion1 && observation.Version != link.WireVersion2) ||
			!classify.ValidName(observation.Flow) || !validDigest(observation.Digest) {
			return fmt.Errorf("invalid receive observation %d", index+1)
		}
		if observation.At.IsZero() || observation.OffsetNS < previousOffset ||
			(index == 0 && observation.OffsetNS != 0) {
			return fmt.Errorf("invalid receive timeline at observation %d", index+1)
		}
		previousOffset = observation.OffsetNS
		observedBytes += uint64(observation.Bytes)
	}
	if observedBytes != report.Bytes {
		return fmt.Errorf("receive observations sum to %d bytes with total %d", observedBytes, report.Bytes)
	}
	return nil
}

func validDigest(value string) bool {
	var bytes [32]byte
	if len(value) != 2*len(bytes) {
		return false
	}
	_, err := hex.Decode(bytes[:], []byte(value))
	return err == nil
}

func sameDatagram(expected *PacketEvent, observed link.Observation) bool {
	return expected.Flow == observed.Flow &&
		expected.Sequence == observed.Sequence &&
		expected.Mark == observed.Mark &&
		expected.Version == observed.Version &&
		expected.Bytes == observed.Bytes &&
		expected.Digest == observed.Digest
}
