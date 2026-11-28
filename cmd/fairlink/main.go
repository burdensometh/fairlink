package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"fairlink/link"
)

const usage = `Usage: fairlink <command> [options]

  serve   Receive, classify, shape and forward Fairlink UDP datagrams
  inject  Send a v1 wire fixture to a loopback UDP destination
  replay  Drive QoS with a manual clock and send through real UDP
  config  Check or rewrite a version 1 QoS configuration
  verify  Compare send history with a separate probe report
  preview  Classify a v1 wire fixture with one or two configs
  checkpoint  Save v1 metrics or compare two readings
  fixture  Produce or inspect v1 wire fixtures
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, err := io.WriteString(stdout, usage)
		return err
	case "serve":
		return serve(ctx, args[1:], stdout, stderr)
	case "inject":
		return inject(ctx, args[1:], stdout, stderr)
	case "replay":
		return replay(ctx, args[1:], stdout, stderr)
	case "config":
		return configCommand(args[1:], stdout, stderr)
	case "fixture":
		return fixtureCommand(ctx, args[1:], stdout, stderr)
	case "checkpoint":
		return checkpointCommand(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "preview":
		return previewCommand(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

// loadFixture returns complete wire frames, retaining each record's version.
func loadFixture(path string) ([]link.Frame, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return link.ReadFixture(file)
}

func writeJSONFile(path string, value any) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".fairlink-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()
	if err := writeJSON(temporary, value); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
