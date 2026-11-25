package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func ReadV1(reader io.Reader) (Config, error) {
	payload, err := io.ReadAll(io.LimitReader(reader, MaxConfigBytes+1))
	if err != nil {
		return Config{}, err
	}
	if len(payload) > MaxConfigBytes {
		return Config{}, fmt.Errorf("QoS configuration exceeds %d bytes", MaxConfigBytes)
	}
	if err := checkJSON(bytes.NewReader(payload)); err != nil {
		return Config{}, err
	}
	var config Config
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode QoS configuration: %w", err)
	}
	if err := config.Check(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func checkJSON(reader io.Reader) error {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	if err := checkValue(decoder, "$", 0); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected second JSON value")
		}
		return err
	}
	return nil
}

func checkValue(decoder *json.Decoder, path string, depth int) error {
	if depth > 32 {
		return fmt.Errorf("%s: nesting too deep", path)
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		keys := make(map[string]struct{})
		for decoder.More() {
			raw, err := decoder.Token()
			if err != nil {
				return err
			}
			key := raw.(string)
			if key != strings.ToLower(key) {
				return fmt.Errorf("%s: noncanonical key %q", path, key)
			}
			if _, exists := keys[key]; exists {
				return fmt.Errorf("%s: duplicate key %q", path, key)
			}
			keys[key] = struct{}{}
			if err := checkValue(decoder, path+"."+key, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for index := 0; decoder.More(); index++ {
			if err := checkValue(decoder, fmt.Sprintf("%s[%d]", path, index), depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = decoder.Token()
	return err
}

func WriteV1(writer io.Writer, config Config) error {
	if err := config.Check(); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(config.canonical())
}

func LoadV1(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer file.Close()
	return ReadV1(file)
}

// SaveV1 writes and syncs a new sibling before atomically replacing the target.
func SaveV1(path string, config Config) error {
	if err := config.Check(); err != nil {
		return err
	}
	return writeAtomicFile(path, func(writer io.Writer) error {
		return WriteV1(writer, config)
	})
}

func writeAtomicFile(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".fairlink-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := write(temp); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("file replaced; reopen parent for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("file replaced; sync parent: %w", err)
	}
	return nil
}
