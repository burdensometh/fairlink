package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"fairlink/classify"
	"fairlink/queues"
)

const (
	CheckpointVersion  = 1
	MaxCheckpointBytes = 4 << 20
)

// Checkpoint is a durable observation. It contains queue depths and token
// balances for audit, along with the run identifier supplied by the recorder.
type Checkpoint struct {
	Version  int      `json:"version"`
	Run      string   `json:"run"`
	Snapshot Snapshot `json:"snapshot"`
}

func NewCheckpoint(run string, snapshot Snapshot) (Checkpoint, error) {
	checkpoint := Checkpoint{Version: CheckpointVersion, Run: run, Snapshot: snapshot}
	return checkpoint, checkpoint.Check()
}

func (c Checkpoint) Check() error {
	if c.Version != CheckpointVersion || !classify.ValidName(c.Run) {
		return fmt.Errorf("checkpoint needs version 1 and a valid run identifier")
	}
	return c.Snapshot.Audit()
}

func ReadCheckpoint(reader io.Reader) (Checkpoint, error) {
	var checkpoint Checkpoint
	if err := readMeasurement(reader, &checkpoint); err != nil {
		return checkpoint, err
	}
	return checkpoint, checkpoint.Check()
}

func ReadSnapshot(reader io.Reader) (Snapshot, error) {
	var snapshot Snapshot
	if err := readMeasurement(reader, &snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, snapshot.Audit()
}

func readMeasurement(reader io.Reader, destination any) error {
	payload, err := io.ReadAll(io.LimitReader(reader, MaxCheckpointBytes+1))
	if err != nil {
		return err
	}
	if len(payload) > MaxCheckpointBytes {
		return fmt.Errorf("measurement exceeds %d bytes", MaxCheckpointBytes)
	}
	if err := checkJSON(bytes.NewReader(payload)); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination)
}

func WriteCheckpoint(writer io.Writer, checkpoint Checkpoint) error {
	if err := checkpoint.Check(); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(checkpoint)
}

func LoadCheckpoint(path string) (Checkpoint, error) {
	file, err := os.Open(path)
	if err != nil {
		return Checkpoint{}, err
	}
	defer file.Close()
	return ReadCheckpoint(file)
}

func SaveCheckpoint(path string, checkpoint Checkpoint) error {
	return writeAtomicFile(path, func(writer io.Writer) error {
		return WriteCheckpoint(writer, checkpoint)
	})
}

type Window struct {
	Run             string       `json:"run"`
	StartGeneration uint64       `json:"start_generation"`
	EndGeneration   uint64       `json:"end_generation"`
	ElapsedNanos    int64        `json:"elapsed_ns"`
	Traffic         Traffic      `json:"traffic"`
	Malformed       Volume       `json:"malformed"`
	CRCFailures     Volume       `json:"crc_failures"`
	BacklogStart    queues.Depth `json:"backlog_start"`
	BacklogEnd      queues.Depth `json:"backlog_end"`
	BytesPerSecond  float64      `json:"bytes_per_second"`
}

func Between(before, after Checkpoint) (Window, error) {
	if err := errors.Join(before.Check(), after.Check()); err != nil {
		return Window{}, err
	}
	first, last := before.Snapshot, after.Snapshot
	if before.Run != after.Run || !last.At.After(first.At) ||
		last.Generation < first.Generation || last.EventCursor < first.EventCursor {
		return Window{}, fmt.Errorf("checkpoints must be ordered measurements from the same run")
	}
	delta, err := subtractTraffic(last.Totals, first.Totals)
	if err != nil {
		return Window{}, err
	}
	malformed, err := subtractVolume(last.Malformed, first.Malformed)
	if err != nil {
		return Window{}, fmt.Errorf("malformed: %w", err)
	}
	crcFailures, err := subtractVolume(last.CRCFailures, first.CRCFailures)
	if err != nil {
		return Window{}, fmt.Errorf("crc failures: %w", err)
	}
	elapsed := last.At.Sub(first.At)
	return Window{
		Run: before.Run, StartGeneration: first.Generation, EndGeneration: last.Generation,
		ElapsedNanos: elapsed.Nanoseconds(), Traffic: delta, Malformed: malformed, CRCFailures: crcFailures,
		BacklogStart: first.Backlog, BacklogEnd: last.Backlog,
		BytesPerSecond: float64(delta.Sent.Bytes) / elapsed.Seconds(),
	}, nil
}

func subtractTraffic(after, before Traffic) (Traffic, error) {
	received, rErr := subtractVolume(after.Received, before.Received)
	enqueued, eErr := subtractVolume(after.Enqueued, before.Enqueued)
	sent, sErr := subtractVolume(after.Sent, before.Sent)
	if err := errors.Join(rErr, eErr, sErr); err != nil {
		return Traffic{}, err
	}
	if after.FailedWrites < before.FailedWrites || after.Retries < before.Retries || after.Waited < before.Waited {
		return Traffic{}, fmt.Errorf("traffic counters decreased")
	}
	drops := make(map[queues.Reason]Volume)
	for reason, old := range before.Dropped {
		if _, err := subtractVolume(after.Dropped[reason], old); err != nil {
			return Traffic{}, fmt.Errorf("%s: %w", reason, err)
		}
	}
	for reason, current := range after.Dropped {
		delta, err := subtractVolume(current, before.Dropped[reason])
		if err != nil {
			return Traffic{}, fmt.Errorf("%s: %w", reason, err)
		}
		if delta.Packets != 0 || delta.Bytes != 0 {
			drops[reason] = delta
		}
	}
	return Traffic{
		Received: received, Enqueued: enqueued, Sent: sent, Dropped: drops,
		FailedWrites: after.FailedWrites - before.FailedWrites, Retries: after.Retries - before.Retries,
		Waited: after.Waited - before.Waited,
	}, nil
}

func subtractVolume(after, before Volume) (Volume, error) {
	if after.Packets < before.Packets || after.Bytes < before.Bytes {
		return Volume{}, fmt.Errorf("traffic volume decreased")
	}
	return Volume{Packets: after.Packets - before.Packets, Bytes: after.Bytes - before.Bytes}, nil
}
