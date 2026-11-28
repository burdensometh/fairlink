package link

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

const (
	MaxProbeEvents = 100_000
	MaxProbeFlows  = 4096
	probeWindow    = 128
)

type Observation struct {
	Flow     string    `json:"flow"`
	Sequence uint64    `json:"sequence"`
	Mark     uint8     `json:"mark"`
	Version  uint8     `json:"wire_version"`
	Bytes    int       `json:"bytes"`
	Digest   string    `json:"payload_sha256"`
	At       time.Time `json:"at"`
	OffsetNS int64     `json:"offset_ns"`
}

type FlowObservation struct {
	Flow          string `json:"flow"`
	Packets       uint64 `json:"packets"`
	Bytes         uint64 `json:"bytes"`
	First         uint64 `json:"first_sequence"`
	Highest       uint64 `json:"highest_sequence"`
	ForwardGaps   uint64 `json:"forward_gaps"`
	OutOfOrder    uint64 `json:"out_of_order"`
	Duplicates    uint64 `json:"duplicates_in_window"`
	OutsideWindow uint64 `json:"outside_window"`
}

func (state *probeFlow) record(sequence uint64, size int) {
	view := &state.observation
	if view.Packets == 0 {
		view.First = sequence
		view.Highest = sequence
	}
	view.Packets++
	view.Bytes += uint64(size)
	if sequence > view.Highest {
		view.ForwardGaps += sequence - view.Highest - 1
		view.Highest = sequence
	}
	if view.Highest-sequence >= probeWindow {
		view.OutsideWindow++
		return
	}
	index := sequence % probeWindow
	if state.valid[index] && state.seen[index] == sequence {
		view.Duplicates++
		return
	}
	if sequence < view.Highest {
		view.OutOfOrder++
	}
	state.valid[index] = true
	state.seen[index] = sequence
}

type probeFlow struct {
	observation FlowObservation
	seen        [probeWindow]uint64
	valid       [probeWindow]bool
}

type ProbeReport struct {
	Packets       uint64            `json:"packets"`
	Bytes         uint64            `json:"bytes"`
	V1Packets     uint64            `json:"v1_packets"`
	V2Packets     uint64            `json:"v2_packets"`
	Malformed     uint64            `json:"malformed"`
	CRCFailures   uint64            `json:"crc_failures"`
	Untracked     uint64            `json:"untracked_flows_packets"`
	OmittedEvents uint64            `json:"omitted_events"`
	FirstAt       *time.Time        `json:"first_at,omitempty"`
	LastAt        *time.Time        `json:"last_at,omitempty"`
	Flows         []FlowObservation `json:"flows"`
	Events        []Observation     `json:"events"`
}

type Probe struct {
	report ProbeReport
	flows  map[string]*probeFlow
	limit  int
}

func NewProbe(limit int) (*Probe, error) {
	if limit < 0 || limit > MaxProbeEvents {
		return nil, fmt.Errorf("probe event cap must be 0–%d", MaxProbeEvents)
	}
	return &Probe{limit: limit, flows: make(map[string]*probeFlow)}, nil
}

func (p *Probe) Record(event ReceiveEvent) {
	if event.Err != nil {
		if isCRCError(event.Err) {
			// A failed v2 checksum is classified before any flow accounting and
			// must not be confused with a structurally malformed datagram.
			p.report.CRCFailures++
			return
		}
		p.report.Malformed++
		return
	}
	frame := event.Frame
	packet := frame.PacketEnvelope
	at := event.At
	if p.report.FirstAt == nil {
		p.report.FirstAt = &at
	}
	p.report.LastAt = &at
	p.report.Packets++
	p.report.Bytes += uint64(event.Bytes)
	switch frame.Version {
	case WireVersion1:
		p.report.V1Packets++
	case WireVersion2:
		p.report.V2Packets++
	}
	state := p.flows[packet.Flow]
	if state == nil && len(p.flows) < MaxProbeFlows {
		state = &probeFlow{observation: FlowObservation{Flow: packet.Flow}}
		p.flows[packet.Flow] = state
	}
	if state == nil {
		p.report.Untracked++
	} else {
		state.record(packet.Sequence, event.Bytes)
	}
	if len(p.report.Events) == p.limit {
		p.report.OmittedEvents++
		return
	}
	p.report.Events = append(p.report.Events, Observation{
		Flow: packet.Flow, Sequence: packet.Sequence, Mark: uint8(packet.Mark), Version: frame.Version,
		Bytes: event.Bytes, Digest: PayloadDigest(packet.Body),
		At: at, OffsetNS: at.Sub(*p.report.FirstAt).Nanoseconds(),
	})
}

func isCRCError(err error) bool {
	return errors.Is(err, ErrFrameCRC)
}

func (p *Probe) Packets() uint64 {
	return p.report.Packets
}

func (p *Probe) Report() ProbeReport {
	report := p.report
	if report.FirstAt != nil {
		first, last := *report.FirstAt, *report.LastAt
		report.FirstAt = &first
		report.LastAt = &last
	}
	report.Flows = make([]FlowObservation, 0, len(p.flows))
	for _, current := range p.flows {
		report.Flows = append(report.Flows, current.observation)
	}
	sort.Slice(report.Flows, func(i, j int) bool { return report.Flows[i].Flow < report.Flows[j].Flow })
	report.Events = append([]Observation{}, p.report.Events...)
	return report
}
