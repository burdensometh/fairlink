package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fairlink/classify"
	"fairlink/link"
)

func TestReplayReportsUnreferencedCorruptLineBeforeSending(t *testing.T) {
	dir := t.TempDir()
	var frames bytes.Buffer
	writer := link.NewFixtureWriter(&frames)
	for _, packet := range []classify.PacketEnvelope{
		{Flow: "alpha", Sequence: 1, Body: []byte{1, 2, 3}},
		{Flow: "alpha", Sequence: 2, Body: []byte{4, 5, 6}},
	} {
		if err := writer.Append(packet); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	// A corrupt record the scenario never refers to must still be reported
	// before anything is sent.
	frames.WriteString("definitely-not-hex\n")
	fixture := filepath.Join(dir, "frames.hex")
	if err := os.WriteFile(fixture, frames.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	scenario := filepath.Join(dir, "scenario.json")
	content := `{"version":1,"start":"2026-11-25T12:00:00Z","actions":[{"op":"admit","first":0,"count":2}]}`
	if err := os.WriteFile(scenario, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := replay(context.Background(), []string{
		"-config", filepath.Join("..", "..", "configs", "v1.json"),
		"-frames", fixture,
		"-scenario", scenario,
		"-to", "127.0.0.1:1",
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "fixture line 4") {
		t.Fatalf("corrupt unreferenced record not reported: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("replay produced output despite the corrupt fixture: %q", stdout.String())
	}
}
