package control

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"fairlink/classify"
	"fairlink/link"
	"fairlink/pacer"
	"fairlink/queues"
	"fairlink/scheduler"
)

var ErrAdmissionClosed = errors.New("admission is closed")

// InstanceIDPrefix marks the random process identifier minted when an engine is
// constructed. Two engines can never share an instance identifier.
const InstanceIDPrefix = "inst-"

// newInstanceID mints an identity for one running service instance. Restarting
// a process constructs a fresh engine and therefore gets a fresh identity.
func newInstanceID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("mint instance identity: %w", err)
	}
	return InstanceIDPrefix + hex.EncodeToString(raw[:]), nil
}

// ValidInstanceID reports whether id could have been minted by newInstanceID
// or supplied as an explicit operator grouping identifier.
func ValidInstanceID(id string) bool {
	return classify.ValidName(id)
}

type Attempt struct {
	QueueID    uint64
	Class      string
	Flow       string
	Sequence   uint64
	Generation uint64
	Round      uint64
	Number     int
}

type ReloadBoundary struct {
	Previous uint64
	Next     uint64
}

// Hooks are synchronous, run under the engine lock, and must not re-enter the
// engine. A feedback observer cannot cancel an already accepted UDP write.
type Hooks struct {
	BeforeTake    func(Attempt) error
	AfterReserve  func(Attempt) error
	AfterFeedback func(Attempt, link.LinkFeedback)
	BeforeReload  func(ReloadBoundary) error
}

type Engine struct {
	mu        sync.Mutex
	clock     pacer.Clock
	sender    link.Sender
	hooks     Hooks
	changed   chan struct{}
	runnable  chan struct{}
	ownedLoop bool

	instance      string
	generation    uint64
	current       *compiledConfig
	admissionOpen bool
	waiting       int
	queues        *queues.Store
	ledger        *pacer.TokenLedger
	scheduler     *scheduler.Scheduler

	events       history
	totals       Traffic
	retired      Traffic
	malformed    Volume
	classMetrics map[string]*Traffic
	roundTotals  RoundTotals
	lastRound    scheduler.SchedulerRound
}

func NewEngine(config Config, clock pacer.Clock, sender link.Sender, hooks Hooks) (*Engine, error) {
	if clock == nil || sender == nil {
		return nil, errors.New("clock and link sender are required")
	}
	instance, err := newInstanceID()
	if err != nil {
		return nil, err
	}
	current, err := config.compile(1)
	if err != nil {
		return nil, err
	}
	queue, err := queues.New(config.GlobalQueue, current.policies)
	if err != nil {
		return nil, err
	}
	ledger, err := pacer.New(current.topology, clock.Now())
	if err != nil {
		return nil, err
	}
	schedule, err := scheduler.New(current.classes, config.Scheduler)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		clock: clock, sender: sender, hooks: hooks, changed: make(chan struct{}), runnable: make(chan struct{}, 1),
		instance: instance, generation: 1, current: current, admissionOpen: true, queues: queue, ledger: ledger,
		scheduler: schedule, classMetrics: make(map[string]*Traffic, len(current.classes)),
	}
	for name := range current.byName {
		e.classMetrics[name] = &Traffic{}
	}
	return e, nil
}

func (e *Engine) notifyAdmissions() {
	if e.waiting != 0 {
		close(e.changed)
		e.changed = make(chan struct{})
	}
}

func (e *Engine) notifyScheduler() {
	select {
	case e.runnable <- struct{}{}:
	default:
	}
}

func (e *Engine) AdmissionWait() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current.wait
}

func (e *Engine) CloseAdmission() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.admissionOpen = false
	e.notifyAdmissions()
	e.notifyScheduler()
}

func (e *Engine) Config() (Config, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.current.config.clone(), e.generation
}

// Instance returns the identity minted when this running engine was created.
// It stays constant for the lifetime of the process, so a restart yields a
// different value.
func (e *Engine) Instance() string {
	return e.instance
}
