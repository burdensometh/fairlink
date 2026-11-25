package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"fairlink/control"
)

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "configs/v1.json", "v1 configuration path")
	ingress := flags.String("ingress", "127.0.0.1:31320", "UDP listen address")
	egress := flags.String("egress", "127.0.0.1:31321", "UDP destination address")
	httpAddr := flags.String("http", "127.0.0.1:31322", "HTTP control address")
	writeTimeout := flags.Duration("write-timeout", 100*time.Millisecond, "maximum UDP write duration")
	drain := flags.Duration("drain-timeout", 3*time.Second, "shutdown backlog deadline")
	ready := flags.String("ready-file", "", "write bound addresses to this JSON file")
	final := flags.String("final-status", "", "write final status to this JSON file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve takes flags only")
	}
	config, err := control.LoadV1(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	service, err := control.OpenService(config, control.ServiceOptions{
		Ingress: *ingress, Egress: *egress, HTTP: *httpAddr, WriteTimeout: *writeTimeout, DrainTimeout: *drain,
	}, control.Hooks{})
	if err != nil {
		return err
	}
	defer service.Close()

	endpoints := service.Endpoints()
	if *ready != "" {
		if err := writeJSONFile(*ready, endpoints); err != nil {
			return fmt.Errorf("write readiness file: %w", err)
		}
	}
	if err := writeJSON(stdout, endpoints); err != nil {
		return err
	}
	err = service.Run(ctx)
	if *final != "" {
		err = errors.Join(err, writeJSONFile(*final, service.Engine.Snapshot()))
	}
	return err
}
