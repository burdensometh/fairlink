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
	CheckpointVersion       = 2
	LegacyCheckpointVersion = 1
	MaxCheckpointBytes      = 4 << 20
)

var (
	// ErrInstanceMismatch means two checkpoints demonstrably came from different
	// running service instances and must never be stitched into one window.
	ErrInstanceMismatch = errors.New("checkpoints come from different service instances")
	// ErrInstanceUnknown means the running instance cannot be proven identical,
	// so a window requires an explicit operator grouping.
	ErrInstanceUnknown = errors.New("instance identity unknown; window requires explicit grouping")
)

// Checkpoint is a durable observation. It contains queue depths and token
// balances for audit, along with the run label supplied by the recorder and,
// for version 2, the identity of the running service instance that observed it.
type Checkpoint struct {
	Version  int      `json:"version"`
	Run      string   `json:"run"`
	Instance string   `json:"instance,omitempty"`
	Snapshot Snapshot `json:"snapshot"`
}

// NewCheckpoint records a version 2 checkpoint. The running instance identity
// is taken from the snapshot so every checkpoint produced by one service
// process shares it, while a restarted process is immediately distinguishable.
func NewCheckpoint(run string, snapshot Snapshot) (Checkpoint, error) {
	checkpoint := Checkpoint{
		Version:  CheckpointVersion,
		Run:      run,
		Instance: snapshot.InstanceID,
		Snapshot: snapshot,
	}
	return checkpoint, checkpoint.Check()
}

func (c Checkpoint) Check() error {
	if !classify.ValidName(c.Run) {
		return fmt.Errorf("checkpoint needs a valid run identifier")
	}
	switch c.Version {
	case CheckpointVersion:
		if c.Instance != "" && !ValidInstanceID(c.Instance) {
			return fmt.Errorf("checkpoint instance identity is invalid")
		}
	case LegacyCheckpointVersion:
		// Historical version 1 files predate instance identity. A value here
		// means the file is malformed rather than a genuine legacy record.
		if c.Instance != "" {
			return fmt.Errorf("version 1 checkpoint cannot carry an instance identity")
		}
	default:
		return fmt.Errorf("checkpoint needs version %d or legacy version %d", CheckpointVersion, LegacyCheckpointVersion)
	}
	return c.Snapshot.Audit()
}

// Legacy reports whether this checkpoint uses the pre-identity version 1
// format. Legacy checkpoints can never prove which running instance observed
// them.
func (c Checkpoint) Legacy() bool {
	return c.Version == LegacyCheckpointVersion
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

// UpgradeToV2 converts a legacy version 1 checkpoint to version 2. The old
// format never recorded which running process observed the data, so the
// converted record keeps an empty instance and remains explicitly unknown.
// The source is fully parsed and audited before any output is produced, and
// SaveCheckpoint replaces atomically, so a conservation failure or interrupted
// conversion leaves the original file untouched.
func UpgradeToV2(legacy Checkpoint) (Checkpoint, error) {
	if legacy.Version != LegacyCheckpointVersion || legacy.Instance != "" {
		return Checkpoint{}, fmt.Errorf("upgrade needs a legacy version %d checkpoint without instance identity", LegacyCheckpointVersion)
	}
	if err := legacy.Check(); err != nil {
		return Checkpoint{}, fmt.Errorf("legacy checkpoint failed conservation audit: %w", err)
	}
	upgraded := legacy
	upgraded.Version = CheckpointVersion
	upgraded.Instance = ""
	return upgraded, upgraded.Check()
}

// WindowOptions controls how two checkpoints are combined into a window.
type WindowOptions struct {
	// Group asserts that two checkpoints whose running instance cannot be
	// proven identical nevertheless belong to one explicitly labeled group.
	// It is only accepted when identity is genuinely unknown.
	Group string
}

type Window struct {
	Run               string       `json:"run"`
	Instance          string       `json:"instance,omitempty"`
	IdentityConfirmed bool         `json:"identity_confirmed"`
	IdentityNote      string       `json:"identity_note,omitempty"`
	StartGeneration   uint64       `json:"start_generation"`
	EndGeneration     uint64       `json:"end_generation"`
	ElapsedNanos      int64        `json:"elapsed_ns"`
	Traffic           Traffic      `json:"traffic"`
	Malformed         Volume       `json:"malformed"`
	BacklogStart      queues.Depth `json:"backlog_start"`
	BacklogEnd        queues.Depth `json:"backlog_end"`
	BytesPerSecond    float64      `json:"bytes_per_second"`
}

// Between computes a measurement window from two ordered checkpoints. Two
// checkpoints with known but different instance identities are rejected
// outright: even if event cursors and counter directions look plausible, the
// readings come from two restarted processes and cannot share a throughput
// window. When one or both records lack instance identity, the caller must
// supply an explicit WindowOptions.Group asserting the pairing; the resulting
// window is marked unconfirmed and says so.
func Between(before, after Checkpoint, options ...WindowOptions) (Window, error) {
	if err := errors.Join(before.Check(), after.Check()); err != nil {
		return Window{}, err
	}
	var option WindowOptions
	if len(options) > 1 {
		return Window{}, errors.New("at most one WindowOptions value is allowed")
	}
	if len(options) == 1 {
		option = options[0]
		if option.Group != "" && !classify.ValidName(option.Group) {
			return Window{}, fmt.Errorf("explicit group needs a valid run identifier")
		}
	}
	first, last := before.Snapshot, after.Snapshot
	if before.Run != after.Run || !last.At.After(first.At) ||
		last.Generation < first.Generation || last.EventCursor < first.EventCursor {
		return Window{}, fmt.Errorf("checkpoints must be ordered measurements from the same run")
	}
	instance, confirmed, err := resolveWindowIdentity(before, after, option)
	if err != nil {
		return Window{}, err
	}
	delta, err := subtractTraffic(last.Totals, first.Totals)
	if err != nil {
		return Window{}, err
	}
	malformed, err := subtractVolume(last.Malformed, first.Malformed)
	if err != nil {
		return Window{}, fmt.Errorf("malformed: %w", err)
	}
	elapsed := last.At.Sub(first.At)
	window := Window{
		Run: before.Run, Instance: instance, IdentityConfirmed: confirmed,
		StartGeneration: first.Generation, EndGeneration: last.Generation,
		ElapsedNanos: elapsed.Nanoseconds(), Traffic: delta, Malformed: malformed,
		BacklogStart: first.Backlog, BacklogEnd: last.Backlog,
		BytesPerSecond: float64(delta.Sent.Bytes) / elapsed.Seconds(),
	}
	if !confirmed {
		window.IdentityNote = fmt.Sprintf(
			"instance identity unknown; window grouped explicitly as %q and is not attributable to one running process",
			option.Group)
	}
	return window, nil
}

// resolveWindowIdentity enforces the restart boundary. It returns the shared
// instance identity when both records prove the same process, an error when
// they prove different processes, and an unconfirmed identity only when the
// operator explicitly groups records that cannot be proven identical.
func resolveWindowIdentity(before, after Checkpoint, option WindowOptions) (string, bool, error) {
	beforeKnown := before.Version == CheckpointVersion && before.Instance != ""
	afterKnown := after.Version == CheckpointVersion && after.Instance != ""
	switch {
	case beforeKnown && afterKnown:
		if option.Group != "" {
			return "", false, fmt.Errorf("%w: explicit group cannot override known instance identity", ErrInstanceMismatch)
		}
		if before.Instance != after.Instance {
			return "", false, fmt.Errorf("%w: run %q spans instances %q and %q",
				ErrInstanceMismatch, before.Run, before.Instance, after.Instance)
		}
		return before.Instance, true, nil
	default:
		if option.Group == "" {
			missing := "start and end"
			if beforeKnown {
				missing = "end"
			} else if afterKnown {
				missing = "start"
			}
			return "", false, fmt.Errorf("%w: %s checkpoint predates instance identity", ErrInstanceUnknown, missing)
		}
		if option.Group != before.Run || option.Group != after.Run {
			return "", false, fmt.Errorf("explicit group %q must match the shared run label %q", option.Group, before.Run)
		}
		// Prefer a concrete identity when exactly one record is known; the
		// window still stays unconfirmed because the other half cannot be tied
		// back to that process.
		instance := before.Instance
		if instance == "" {
			instance = after.Instance
		}
		return instance, false, nil
	}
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
