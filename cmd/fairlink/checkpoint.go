package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"fairlink/control"
)

func checkpointCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	statusPath := flags.String("status", "", "raw status snapshot to save as v1")
	run := flags.String("run", "", "identifier for the measured service run")
	output := flags.String("write", "-", "output path when converting a snapshot")
	before := flags.String("before", "", "starting v1 checkpoint for a measurement window")
	after := flags.String("after", "", "ending v1 checkpoint for a measurement window")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("checkpoint takes flags only")
	}
	switch {
	case *statusPath != "" && *run != "" && *before == "" && *after == "":
		return createCheckpoint(*statusPath, *run, *output, stdout)
	case *before != "" && *after != "" && *run == "" && *statusPath == "" && *output == "-":
		return reportWindow(*before, *after, stdout)
	default:
		return errors.New("checkpoint needs -status with -run, or -before with -after")
	}
}

func createCheckpoint(path, run, output string, writer io.Writer) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	snapshot, err := control.ReadSnapshot(file)
	if err != nil {
		return fmt.Errorf("read snapshot: %w", err)
	}
	checkpoint, err := control.NewCheckpoint(run, snapshot)
	if err != nil {
		return err
	}
	if output == "-" {
		return control.WriteCheckpoint(writer, checkpoint)
	}
	return control.SaveCheckpoint(output, checkpoint)
}

func reportWindow(beforePath, afterPath string, writer io.Writer) error {
	before, err := control.LoadCheckpoint(beforePath)
	if err != nil {
		return fmt.Errorf("load start checkpoint: %w", err)
	}
	after, err := control.LoadCheckpoint(afterPath)
	if err != nil {
		return fmt.Errorf("load end checkpoint: %w", err)
	}
	result, err := control.Between(before, after)
	if err != nil {
		return err
	}
	return writeJSON(writer, result)
}
