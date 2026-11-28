package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"fairlink/classify"
	"fairlink/control"
)

func checkpointCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	statusPath := flags.String("status", "", "raw status snapshot to save as a v2 checkpoint")
	run := flags.String("run", "", "identifier for the measured service run")
	output := flags.String("write", "-", "output path when converting a snapshot or upgrading a checkpoint")
	before := flags.String("before", "", "starting checkpoint for a measurement window")
	after := flags.String("after", "", "ending checkpoint for a measurement window")
	convert := flags.String("convert", "", "upgrade a legacy v1 checkpoint to v2 (writes to -write)")
	group := flags.String("group", "", "explicit group label allowing a window when instance identity is unknown")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("checkpoint takes flags only")
	}
	hasWindow := *before != "" || *after != ""
	switch {
	case *convert != "":
		if *statusPath != "" || *run != "" || hasWindow || *group != "" {
			return errors.New("-convert only combines with -write")
		}
		return convertCheckpoint(*convert, *output, stdout)
	case *statusPath != "" && *run != "" && *before == "" && *after == "" && *convert == "":
		if *group != "" {
			return errors.New("-group only applies to a measurement window")
		}
		return createCheckpoint(*statusPath, *run, *output, stdout)
	case *before != "" && *after != "" && *run == "" && *statusPath == "" && *convert == "" && *output == "-":
		if *group != "" && !classify.ValidName(*group) {
			return errors.New("-group needs a valid run identifier")
		}
		return reportWindow(*before, *after, *group, stdout)
	default:
		return errors.New("checkpoint needs -status with -run, -before with -after, or -convert with -write")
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

func reportWindow(beforePath, afterPath, group string, writer io.Writer) error {
	before, err := control.LoadCheckpoint(beforePath)
	if err != nil {
		return fmt.Errorf("load start checkpoint: %w", err)
	}
	after, err := control.LoadCheckpoint(afterPath)
	if err != nil {
		return fmt.Errorf("load end checkpoint: %w", err)
	}
	options := control.WindowOptions{}
	if group != "" {
		options.Group = group
	}
	result, err := control.Between(before, after, options)
	if err != nil {
		return err
	}
	return writeJSON(writer, result)
}

// convertCheckpoint upgrades one legacy v1 file. The source is parsed and
// audited before anything is written; saving is atomic, so an interrupted
// conversion or a conservation failure leaves the original file in place.
// Writing back to the source path therefore cannot truncate or corrupt it.
func convertCheckpoint(source, output string, writer io.Writer) error {
	legacy, err := control.LoadCheckpoint(source)
	if err != nil {
		return fmt.Errorf("load legacy checkpoint: %w", err)
	}
	upgraded, err := control.UpgradeToV2(legacy)
	if err != nil {
		return err
	}
	if output == "-" {
		return control.WriteCheckpoint(writer, upgraded)
	}
	return control.SaveCheckpoint(output, upgraded)
}
