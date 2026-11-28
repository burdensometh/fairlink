package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"fairlink/classify"
	"fairlink/link"
	"fairlink/pacer"
)

// MaxIngresses bounds the number of local listeners one service may open.
const MaxIngresses = 16

// Ingress is one explicitly named local UDP listener. Empty Name denotes the
// legacy single unnamed listener, whose packets carry no ingress identity.
type Ingress struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
}

type ServiceOptions struct {
	Ingress      string
	Ingresses    []Ingress
	Egress       string
	HTTP         string
	WriteTimeout time.Duration
	DrainTimeout time.Duration
}

type Endpoints struct {
	Ingress   string    `json:"ingress,omitempty"`
	Ingresses []Ingress `json:"ingresses,omitempty"`
	Egress    string    `json:"egress"`
	HTTP      string    `json:"http"`
}

type ingressReader struct {
	name   string
	reader *link.UDPReader
}

type Service struct {
	Engine    *Engine
	readers   []ingressReader
	writer    *link.UDPWriter
	listener  net.Listener
	server    *http.Server
	endpoints Endpoints
	drain     time.Duration
	started   atomic.Bool
}

// resolveIngresses prefers the explicit named list and otherwise falls back to
// the legacy single listener. Multiple listeners must all be named so each
// packet's identity is determined by the receiving socket alone.
func resolveIngresses(options ServiceOptions) ([]Ingress, error) {
	if len(options.Ingresses) == 0 {
		if options.Ingress == "" {
			return nil, fmt.Errorf("an ingress listener is required")
		}
		return []Ingress{{Address: options.Ingress}}, nil
	}
	if options.Ingress != "" {
		return nil, fmt.Errorf("set either Ingress or Ingresses, not both")
	}
	if len(options.Ingresses) > MaxIngresses {
		return nil, fmt.Errorf("at most %d ingress listeners are supported", MaxIngresses)
	}
	seen := make(map[string]struct{}, len(options.Ingresses))
	for index, entry := range options.Ingresses {
		if entry.Address == "" {
			return nil, fmt.Errorf("ingress %d has no listen address", index)
		}
		if entry.Name == "" {
			if len(options.Ingresses) != 1 {
				return nil, fmt.Errorf("ingress %d needs a name when several listeners are configured", index)
			}
			continue
		}
		if !classify.ValidName(entry.Name) {
			return nil, fmt.Errorf("invalid ingress name %q", entry.Name)
		}
		if _, duplicate := seen[entry.Name]; duplicate {
			return nil, fmt.Errorf("duplicate ingress name %q", entry.Name)
		}
		seen[entry.Name] = struct{}{}
	}
	return append([]Ingress(nil), options.Ingresses...), nil
}

func OpenService(config Config, options ServiceOptions, hooks Hooks) (*Service, error) {
	if err := config.Check(); err != nil {
		return nil, err
	}
	if err := link.ValidateListener(options.HTTP); err != nil {
		return nil, fmt.Errorf("HTTP listener: %w", err)
	}
	if options.DrainTimeout <= 0 || options.DrainTimeout > time.Minute {
		return nil, fmt.Errorf("drain timeout must be positive and at most one minute")
	}
	specs, err := resolveIngresses(options)
	if err != nil {
		return nil, err
	}
	egress, err := netip.ParseAddrPort(options.Egress)
	if err != nil {
		return nil, fmt.Errorf("egress socket: %w", err)
	}

	readers := make([]ingressReader, 0, len(specs))
	cleanup := true
	defer func() {
		if cleanup {
			for _, ingress := range readers {
				_ = ingress.reader.Close()
			}
		}
	}()
	for _, spec := range specs {
		reader, err := link.ListenUDP(spec.Address)
		if err != nil {
			return nil, fmt.Errorf("ingress socket %q: %w", spec.Address, err)
		}
		readers = append(readers, ingressReader{name: spec.Name, reader: reader})
		ingress, _ := netip.ParseAddrPort(reader.Addr())
		if ingress.Addr().Unmap() == egress.Addr().Unmap() && ingress.Port() == egress.Port() {
			return nil, fmt.Errorf("ingress and egress identify the same UDP socket")
		}
	}
	writer, err := link.DialUDP(options.Egress, options.WriteTimeout)
	if err != nil {
		return nil, fmt.Errorf("egress socket: %w", err)
	}
	defer func() {
		if cleanup {
			_ = writer.Close()
		}
	}()
	engine, err := NewEngine(config, pacer.WallClock{}, writer, hooks)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", options.HTTP)
	if err != nil {
		return nil, fmt.Errorf("HTTP listener: %w", err)
	}

	endpoints := Endpoints{Egress: options.Egress, HTTP: listener.Addr().String()}
	if len(readers) == 1 && readers[0].name == "" {
		endpoints.Ingress = readers[0].reader.Addr()
	} else {
		endpoints.Ingresses = make([]Ingress, len(readers))
		for index, ingress := range readers {
			endpoints.Ingresses[index] = Ingress{Name: ingress.name, Address: ingress.reader.Addr()}
		}
	}

	cleanup = false
	return &Service{
		Engine: engine, readers: readers, writer: writer, listener: listener, drain: options.DrainTimeout,
		endpoints: endpoints,
		server: &http.Server{
			Handler:           engine.Handler(),
			ReadHeaderTimeout: 2 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       15 * time.Second,
			MaxHeaderBytes:    16 << 10,
		},
	}, nil
}

func (s *Service) Endpoints() Endpoints {
	return s.endpoints
}

func (s *Service) Close() {
	_ = s.server.Close()
	_ = s.listener.Close()
	for _, ingress := range s.readers {
		_ = ingress.reader.Close()
	}
	_ = s.writer.Close()
}

type workerResult struct {
	name string
	err  error
}

func (s *Service) Run(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("service already started")
	}
	defer s.Close()

	intake, stopIntake := context.WithCancel(context.Background())
	defer stopIntake()
	dispatch, stopDispatch := context.WithCancel(context.Background())
	defer stopDispatch()

	results := make(chan workerResult, len(s.readers)+2)
	for _, ingress := range s.readers {
		ingress := ingress
		label := "ingress"
		if ingress.name != "" {
			label = "ingress " + ingress.name
		}
		go func() { results <- workerResult{name: label, err: s.receive(intake, ingress)} }()
	}
	go func() { results <- workerResult{name: "scheduler", err: s.Engine.Run(dispatch)} }()
	go func() { results <- workerResult{name: "HTTP", err: s.server.Serve(s.listener)} }()

	var failure error
	finished := 0
	select {
	case <-ctx.Done():
	case worker := <-results:
		finished++
		if worker.err != nil {
			failure = fmt.Errorf("%s stopped: %w", worker.name, worker.err)
		}
	}

	s.Engine.CloseAdmission()
	stopIntake()
	_ = s.server.Close()
	deadline := time.NewTimer(s.drain)
	defer deadline.Stop()
	timedOut := false
	for finished < cap(results) {
		select {
		case worker := <-results:
			finished++
			if unexpectedWorkerFailure(worker.err) {
				failure = errors.Join(failure, fmt.Errorf("%s stopped: %w", worker.name, worker.err))
			}
		case <-deadline.C:
			timedOut = true
			stopDispatch()
		}
	}
	if timedOut {
		depth := s.Engine.Snapshot().Backlog
		if depth.Packets != 0 {
			failure = errors.Join(failure, fmt.Errorf("drain timed out with %d packets and %d bytes queued", depth.Packets, depth.Bytes))
		}
	}
	return failure
}

func unexpectedWorkerFailure(err error) bool {
	return err != nil && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed)
}

func (s *Service) receive(ctx context.Context, ingress ingressReader) error {
	var failure error
	err := ingress.reader.Read(ctx, func(event link.ReceiveEvent) bool {
		if event.Err != nil {
			s.Engine.RecordMalformed(event.Bytes)
			return true
		}
		// The ingress identity comes from the bound listener, never from the
		// datagram body.
		event.Packet.Ingress = ingress.name
		admitContext, cancel := context.WithTimeout(ctx, s.Engine.AdmissionWait())
		_, err := s.Engine.Submit(admitContext, event.Packet)
		cancel()
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return ctx.Err() == nil
		case err != nil:
			failure = err
			return false
		default:
			return true
		}
	})
	if errors.Is(failure, ErrAdmissionClosed) {
		return nil
	}
	return errors.Join(failure, err)
}
