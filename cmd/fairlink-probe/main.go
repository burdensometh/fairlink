package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"fairlink/link"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("fairlink-probe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	address := flags.String("listen", "127.0.0.1:31321", "numeric loopback UDP listen address")
	expect := flags.Uint64("expect", 0, "stop when this number of valid datagrams arrives")
	limit := flags.Int("events", 1024, "maximum individual observations in the report")
	ready := flags.String("ready-file", "", "write the bound address to this JSON file")
	capture := flags.String("frames", "", "also write valid received datagrams as a wire fixture (v1 and v2 records)")
	timeout := flags.Duration("timeout", 10*time.Second, "wall-clock receive deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *timeout <= 0 || *limit < 0 || *limit > link.MaxProbeEvents {
		return errors.New("invalid probe flags")
	}
	if *capture != "" && *expect > link.MaxFixtureFrames {
		return fmt.Errorf("wire capture supports up to %d frames", link.MaxFixtureFrames)
	}

	reader, err := link.ListenUDP(*address)
	if err != nil {
		return err
	}
	defer reader.Close()
	options := link.CaptureOptions{Expected: *expect, EventLimit: *limit}
	if *capture != "" {
		file, err := os.OpenFile(*capture, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		options.Frames = link.NewMixedFixtureWriter(file)
	}
	if *ready != "" {
		if err := publishReady(*ready, reader.Addr()); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	report, runErr := link.Capture(ctx, reader, options)
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return errors.Join(runErr, encoder.Encode(report))
}

func publishReady(path, address string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".ready-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	record := struct {
		Address string `json:"address"`
	}{Address: address}
	if err := json.NewEncoder(file).Encode(record); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
