package control

import (
	"errors"
	"fmt"
	"maps"
	"math"

	"fairlink/queues"
)

// Audit checks the conservation rules of a single consistent snapshot.
func (s Snapshot) Audit() error {
	var problems error
	if s.Generation == 0 || s.At.IsZero() || s.Waiting < 0 || !validDepth(s.Backlog) {
		problems = errors.Join(problems, errors.New("invalid snapshot metadata"))
	}
	// A missing identity is allowed for historical v1 snapshots, but a present
	// one must be well formed so it can safely distinguish process instances.
	if s.InstanceID != "" && !ValidInstanceID(s.InstanceID) {
		problems = errors.Join(problems, fmt.Errorf("invalid instance identity %q", s.InstanceID))
	}
	depths := make(map[string]queues.Depth, len(s.Queues))
	backlog := queues.Depth{}
	for _, queue := range s.Queues {
		if !validDepth(queue.Depth) || queue.Class == "" {
			problems = errors.Join(problems, fmt.Errorf("invalid queue depth for %q", queue.Class))
			continue
		}
		if _, exists := depths[queue.Class]; exists {
			problems = errors.Join(problems, fmt.Errorf("duplicate queue %q", queue.Class))
			continue
		}
		depths[queue.Class] = queue.Depth
		backlog.Packets += queue.Packets
		backlog.Bytes += queue.Bytes
		if (queue.Packets > 0) != (queue.HeadID != 0) || queue.HeadGeneration > s.Generation {
			problems = errors.Join(problems, fmt.Errorf("inconsistent head identity for queue %q", queue.Class))
		}
	}
	if backlog != s.Backlog {
		problems = errors.Join(problems, fmt.Errorf("queue depths sum to %+v with global backlog %+v", backlog, s.Backlog))
	}

	combined := s.Retired.clone()
	if err := auditTraffic(s.Retired, queues.Depth{}); err != nil {
		problems = errors.Join(problems, fmt.Errorf("retired classes: %w", err))
	}
	for _, class := range s.Classes {
		depth, found := depths[class.Class]
		if !found {
			problems = errors.Join(problems, fmt.Errorf("duplicate class or missing queue for %q", class.Class))
			continue
		}
		delete(depths, class.Class)
		if err := auditTraffic(class.Lifetime, depth); err != nil {
			problems = errors.Join(problems, fmt.Errorf("class %s: %w", class.Class, err))
		}
		problems = errors.Join(problems, addTraffic(&combined, class.Lifetime))
	}
	if len(depths) != 0 {
		problems = errors.Join(problems, errors.New("at least one queue has no class counters"))
	}
	if !equalTraffic(combined, s.Totals) {
		problems = errors.Join(problems, errors.New("class counters and retired counters diverge from totals"))
	}
	return errors.Join(problems, auditTraffic(s.Totals, s.Backlog))
}

func validDepth(depth queues.Depth) bool {
	return depth.Packets >= 0 && depth.Packets <= queues.MaxPackets &&
		depth.Bytes >= 0 && depth.Bytes <= queues.MaxBytes
}

func auditTraffic(traffic Traffic, depth queues.Depth) error {
	if !validDepth(depth) {
		return errors.New("invalid backlog depth")
	}
	admitted := traffic.Enqueued
	processed := traffic.Sent
	err := addVolume(&processed, Volume{Packets: uint64(depth.Packets), Bytes: uint64(depth.Bytes)})
	for reason, volume := range traffic.Dropped {
		switch reason {
		case queues.EvictedHead, queues.TransportRejected:
			err = errors.Join(err, addVolume(&processed, volume))
		case queues.ClassLimit, queues.GlobalLimit, queues.PacketTooLarge, queues.WouldBlockClass,
			queues.WouldBlockGlobal, queues.BackpressureExpired:
			err = errors.Join(err, addVolume(&admitted, volume))
		default:
			err = errors.Join(err, fmt.Errorf("unknown drop reason %q", reason))
		}
	}
	if admitted != traffic.Received {
		err = errors.Join(err, fmt.Errorf("received %+v differs from admitted plus rejected %+v", traffic.Received, admitted))
	}
	if processed != traffic.Enqueued {
		err = errors.Join(err, fmt.Errorf("enqueued %+v differs from sent, dropped and queued %+v", traffic.Enqueued, processed))
	}
	closed := traffic.Dropped[queues.TransportRejected].Packets
	if closed > traffic.FailedWrites || traffic.Retries != traffic.FailedWrites-closed ||
		traffic.Waited > traffic.Received.Packets {
		err = errors.Join(err, errors.New("inconsistent retry or admission wait counters"))
	}
	return err
}

func addVolume(out *Volume, delta Volume) error {
	if delta.Packets > math.MaxUint64-out.Packets || delta.Bytes > math.MaxUint64-out.Bytes {
		return errors.New("traffic volume overflow")
	}
	out.merge(delta)
	return nil
}

func addTraffic(out *Traffic, delta Traffic) error {
	var err error
	err = errors.Join(err, addVolume(&out.Received, delta.Received), addVolume(&out.Enqueued, delta.Enqueued), addVolume(&out.Sent, delta.Sent))
	if delta.FailedWrites > math.MaxUint64-out.FailedWrites || delta.Retries > math.MaxUint64-out.Retries || delta.Waited > math.MaxUint64-out.Waited {
		err = errors.Join(err, errors.New("traffic counter overflow"))
	} else {
		out.FailedWrites += delta.FailedWrites
		out.Retries += delta.Retries
		out.Waited += delta.Waited
	}
	for reason, delta := range delta.Dropped {
		volume := out.Dropped[reason]
		if addErr := addVolume(&volume, delta); addErr != nil {
			err = errors.Join(err, addErr)
			continue
		}
		out.Dropped[reason] = volume
	}
	return err
}

func equalTraffic(a, b Traffic) bool {
	return a.Received == b.Received && a.Enqueued == b.Enqueued && a.Sent == b.Sent &&
		a.FailedWrites == b.FailedWrites && a.Retries == b.Retries && a.Waited == b.Waited && maps.Equal(a.Dropped, b.Dropped)
}
