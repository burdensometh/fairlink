package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"fairlink/link"
)

func inject(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("inject", flag.ContinueOnError)
	flags.SetOutput(stderr)
	destination := flags.String("to", "127.0.0.1:31320", "UDP destination")
	fixture := flags.String("frames", "", "wire fixture (v1 or mixed v2) to send")
	spacing := flags.Duration("spacing", 0, "wall time between datagrams")
	timeout := flags.Duration("timeout", 10*time.Second, "entire injection deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *fixture == "" || *timeout <= 0 {
		return errors.New("inject needs -frames and a positive -timeout")
	}
	frames, err := loadFixture(*fixture)
	if err != nil {
		return fmt.Errorf("load wire fixture: %w", err)
	}
	writer, err := link.DialUDP(*destination, 100*time.Millisecond)
	if err != nil {
		return err
	}
	defer writer.Close()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	result, err := link.Inject(ctx, writer, frames, *spacing)
	return errors.Join(err, writeJSON(stdout, result))
}
