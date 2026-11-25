package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"fairlink/control"
	"fairlink/link"
)

func verify(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	historyPath := flags.String("history", "", "complete JSON history from /v1/events")
	replayPath := flags.String("replay", "", "JSON report from fairlink replay")
	probePath := flags.String("probe", "", "JSON report from fairlink-probe")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *probePath == "" || (*historyPath == "") == (*replayPath == "") {
		return errors.New("verify needs -probe and exactly one of -history or -replay")
	}
	var history control.HistoryPage
	if *historyPath != "" {
		if err := parseReport(*historyPath, &history); err != nil {
			return err
		}
	} else {
		var report control.ReplayReport
		if err := parseReport(*replayPath, &report); err != nil {
			return err
		}
		history = report.History
	}
	var probe link.ProbeReport
	if err := parseReport(*probePath, &probe); err != nil {
		return err
	}
	result, err := control.Reconcile(history, probe)
	if err != nil {
		return err
	}
	if err := writeJSON(stdout, result); err != nil {
		return err
	}
	if !result.Equal() {
		return fmt.Errorf("send history and receive report diverged")
	}
	return nil
}

func parseReport(path string, report any) error {
	const maxReportBytes = 64 << 20
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	source := &io.LimitedReader{R: file, N: maxReportBytes + 1}
	decoder := json.NewDecoder(source)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(report); err != nil {
		return fmt.Errorf("read report %s: %w", path, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF || source.N == 0 {
		return fmt.Errorf("report %s must be one JSON document up to %d bytes", path, maxReportBytes)
	}
	return nil
}
