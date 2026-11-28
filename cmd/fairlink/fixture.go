package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"fairlink/link"
)

func fixtureCommand(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("fixture", flag.ContinueOnError)
	flags.SetOutput(stderr)
	plan := flags.String("plan", "", "v1 plan to generate as wire records")
	output := flags.String("write", "", "generated fixture output path")
	frames := flags.String("frames", "", "wire fixture to summarize (v1 or mixed v2)")
	version := flags.Uint("version", 1, "wire version for generated frames: 1 or 2")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("fixture takes flags only")
	}
	switch {
	case *plan != "" && *output != "" && *frames == "":
		if *version != 1 && *version != 2 {
			return errors.New("fixture -version must be 1 or 2")
		}
		volume, err := generateFixture(ctx, *plan, *output, uint8(*version))
		if err != nil {
			return err
		}
		return writeJSON(stdout, volume)
	case *frames != "" && *plan == "" && *output == "":
		recorded, err := loadFixture(*frames)
		if err != nil {
			return err
		}
		summary, err := link.Describe(recorded)
		if err != nil {
			return err
		}
		return writeJSON(stdout, summary)
	default:
		return errors.New("fixture needs -plan and -write, or only -frames")
	}
}

func generateFixture(ctx context.Context, planPath, output string, version uint8) (link.FixtureVolume, error) {
	source, err := os.Open(planPath)
	if err != nil {
		return link.FixtureVolume{}, err
	}
	defer source.Close()
	plan, err := link.ReadPlan(source)
	if err != nil {
		return link.FixtureVolume{}, fmt.Errorf("read traffic plan: %w", err)
	}
	if err := source.Close(); err != nil {
		return link.FixtureVolume{}, err
	}
	temp, err := os.CreateTemp(filepath.Dir(output), ".fixture-*.tmp")
	if err != nil {
		return link.FixtureVolume{}, err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()

	plan.EncodeVersion = version
	// A v2 plan needs a mixed-capable fixture; v1 keeps its historical header.
	writer := link.NewFixtureWriter(temp)
	if version == 2 {
		writer = link.NewMixedFixtureWriter(temp)
	}
	volume, err := link.Generate(ctx, plan, writer)
	if err = errors.Join(err, writer.Close(), temp.Close()); err != nil {
		return volume, err
	}
	return volume, os.Rename(temp.Name(), output)
}
