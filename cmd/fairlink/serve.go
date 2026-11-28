package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"fairlink/classify"
	"fairlink/control"
)

// ingressFlags collects repeatable -ingress values. A bare address keeps the
// legacy unnamed listener; NAME=ADDR names a listener so rules can select on
// its identity.
type ingressFlags struct {
	set    bool
	values []control.Ingress
}

func (f *ingressFlags) String() string {
	if f == nil {
		return ""
	}
	parts := make([]string, len(f.values))
	for i, entry := range f.values {
		if entry.Name == "" {
			parts[i] = entry.Address
		} else {
			parts[i] = entry.Name + "=" + entry.Address
		}
	}
	return strings.Join(parts, ",")
}

func (f *ingressFlags) Set(value string) error {
	entry := control.Ingress{Address: value}
	if name, address, named := strings.Cut(value, "="); named {
		if !classify.ValidName(name) {
			return fmt.Errorf("invalid ingress name %q", name)
		}
		entry = control.Ingress{Name: name, Address: address}
	}
	if entry.Address == "" {
		return errors.New("ingress listener needs an address")
	}
	f.set = true
	f.values = append(f.values, entry)
	return nil
}

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "configs/v1.json", "v1 configuration path")
	ingresses := &ingressFlags{}
	flags.Var(ingresses, "ingress", "UDP listen address, optionally NAME=ADDRESS (repeatable)")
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
	options := control.ServiceOptions{
		Egress: *egress, HTTP: *httpAddr, WriteTimeout: *writeTimeout, DrainTimeout: *drain,
	}
	switch {
	case !ingresses.set:
		options.Ingress = "127.0.0.1:31320"
	case len(ingresses.values) == 1 && ingresses.values[0].Name == "":
		options.Ingress = ingresses.values[0].Address
	default:
		options.Ingresses = ingresses.values
	}
	service, err := control.OpenService(config, options, control.Hooks{})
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
