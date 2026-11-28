package main

import (
	"errors"
	"flag"
	"io"

	"fairlink/control"
)

func previewCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("preview", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "configs/v1.json", "v1 configuration to use")
	previousPath := flags.String("previous", "", "compare selectors with this v1 configuration")
	framesPath := flags.String("frames", "", "wire fixture to classify (v1 or mixed v2)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *framesPath == "" {
		return errors.New("preview needs -frames")
	}
	config, err := control.LoadV1(*configPath)
	if err != nil {
		return err
	}
	var previous *control.Config
	if *previousPath != "" {
		old, err := control.LoadV1(*previousPath)
		if err != nil {
			return err
		}
		previous = &old
	}
	frames, err := loadFixture(*framesPath)
	if err != nil {
		return err
	}
	report, err := control.PreviewFixture(config, previous, frames)
	if err != nil {
		return err
	}
	return writeJSON(stdout, report)
}
