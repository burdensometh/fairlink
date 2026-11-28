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

	"fairlink/link"
	"fairlink/pacer"
)

type ServiceOptions struct {
	Ingress      string
	Egress       string
	HTTP         string
	WriteTimeout time.Duration
	DrainTimeout time.Duration
}

type Endpoints struct {
	Ingress string `json:"ingress"`
	Egress  string `json:"egress"`
	HTTP    string `json:"http"`
}

type Service struct {
	Engine    *Engine
	reader    *link.UDPReader
	writer    *link.UDPWriter
	listener  net.Listener
	server    *http.Server
	endpoints Endpoints
	drain     time.Duration
	started   atomic.Bool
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

	reader, err := link.ListenUDP(options.Ingress)
	if err != nil {
		return nil, fmt.Errorf("ingress socket: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = reader.Close()
		}
	}()
	ingress, _ := netip.ParseAddrPort(reader.Addr())
	egress, err := netip.ParseAddrPort(options.Egress)
	if err != nil {
		return nil, fmt.Errorf("egress socket: %w", err)
	}
	if ingress.Addr().Unmap() == egress.Addr().Unmap() && ingress.Port() == egress.Port() {
		return nil, fmt.Errorf("ingress and egress identify the same UDP socket")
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

	cleanup = false
	return &Service{
		Engine: engine, reader: reader, writer: writer, listener: listener, drain: options.DrainTimeout,
		endpoints: Endpoints{Ingress: reader.Addr(), Egress: options.Egress, HTTP: listener.Addr().String()},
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
	_ = s.reader.Close()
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

	results := make(chan workerResult, 3)
	go func() { results <- workerResult{name: "ingress", err: s.receive(intake)} }()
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

func (s *Service) receive(ctx context.Context) error {
	var failure error
	err := s.reader.Read(ctx, func(event link.ReceiveEvent) bool {
		if event.Err != nil {
			// A v2 checksum failure is metered separately and never reaches
			// classification, a queue or the sender.
			if errors.Is(event.Err, link.ErrFrameCRC) {
				s.Engine.RecordCRCFailure(event.Bytes)
			} else {
				s.Engine.RecordMalformed(event.Bytes)
			}
			return true
		}
		admitContext, cancel := context.WithTimeout(ctx, s.Engine.AdmissionWait())
		_, err := s.Engine.Submit(admitContext, event.Frame)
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
