package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"fairlink/classify"
	"fairlink/control"
	"fairlink/link"
	"fairlink/pacer"
)

type bindings map[string]control.Config

func (b bindings) String() string {
	return "NAME=PATH"
}

func (b bindings) Set(value string) error {
	name, path, balanced := strings.Cut(value, "=")
	if !balanced || !classify.ValidName(name) || path == "" {
		return errors.New("replacement must be NAME=PATH")
	}
	if _, exists := b[name]; exists {
		return fmt.Errorf("replacement name %q is already bound", name)
	}
	config, err := control.LoadV1(path)
	if err != nil {
		return err
	}
	b[name] = config
	return nil
}

func replay(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "configs/v1.json", "initial v1 configuration")
	fixture := flags.String("frames", "", "v1 wire fixture with replay input")
	scenarioPath := flags.String("scenario", "", "deterministic scenario file")
	destination := flags.String("to", "127.0.0.1:31321", "UDP destination")
	timeout := flags.Duration("timeout", 15*time.Second, "wall-clock execution deadline")
	replacements := make(bindings)
	flags.Var(replacements, "replacement", "replacement config mapping NAME=PATH (repeatable)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *fixture == "" || *scenarioPath == "" || *timeout <= 0 {
		return errors.New("replay needs -frames, -scenario and a positive -timeout")
	}
	config, err := control.LoadV1(*configPath)
	if err != nil {
		return fmt.Errorf("load initial config: %w", err)
	}
	frames, err := os.Open(*fixture)
	if err != nil {
		return fmt.Errorf("load wire fixture: %w", err)
	}
	defer frames.Close()
	index, err := link.IndexFixture(frames)
	if err != nil {
		return fmt.Errorf("load wire fixture: %w", err)
	}
	file, err := os.Open(*scenarioPath)
	if err != nil {
		return err
	}
	scenario, err := control.ReadScenario(file)
	file.Close()
	if err != nil {
		return err
	}
	writer, err := link.DialUDP(*destination, 100*time.Millisecond)
	if err != nil {
		return err
	}
	defer writer.Close()
	clock := pacer.NewManualClock(scenario.Start)
	engine, err := control.NewEngine(config, clock, writer, control.Hooks{})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	report, runErr := control.Replay(ctx, engine, clock, scenario, index.Source(frames), replacements)
	return errors.Join(runErr, writeJSON(stdout, report))
}
