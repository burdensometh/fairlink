package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"fairlink/control"
)

func configCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("config", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("file", "configs/v1.json", "v1 configuration to read and validate")
	output := flags.String("write", "", "write canonical v1; use - for stdout")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("config takes flags only")
	}
	config, err := control.LoadV1(*path)
	if err != nil {
		return err
	}
	switch *output {
	case "":
		_, err = fmt.Fprintf(stdout, "v%d valid: %d classes, %d groups, %d rules\n", config.Version, len(config.Classes), len(config.Groups), len(config.Rules))
		return err
	case "-":
		return control.WriteV1(stdout, config)
	default:
		return control.SaveV1(*output, config)
	}
}
