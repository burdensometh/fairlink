package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", e.healthHTTP)
	mux.HandleFunc("GET /v1/status", e.statusHTTP)
	mux.HandleFunc("GET /v1/events", e.historyHTTP)
	mux.HandleFunc("GET /v1/config", e.configHTTP)
	mux.HandleFunc("GET /v1/classify", e.explainHTTP)
	mux.HandleFunc("PUT /v1/config", e.reloadHTTP)
	mux.HandleFunc("POST /v1/config/preflight", e.preflightHTTP)
	mux.HandleFunc("POST /v1/pause", e.pauseHTTP)
	mux.HandleFunc("POST /v1/resume", e.resumeHTTP)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if err != nil || !ip.IsLoopback() {
			writeError(w, http.StatusForbidden, "control endpoint requires a loopback peer")
			return
		}
		if !localHost(r.Host) {
			writeError(w, http.StatusBadRequest, "control endpoint requires a numeric loopback Host")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func localHost(authority string) bool {
	if host, _, err := net.SplitHostPort(authority); err == nil {
		authority = host
	}
	return net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]")).IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: message})
}

func (e *Engine) healthHTTP(w http.ResponseWriter, _ *http.Request) {
	e.mu.Lock()
	open := e.admissionOpen
	e.mu.Unlock()
	status := http.StatusOK
	if !open {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, struct {
		AdmissionOpen bool `json:"admission_open"`
	}{AdmissionOpen: open})
}

func (e *Engine) statusHTTP(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, e.Snapshot())
}

func (e *Engine) historyHTTP(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid events query")
		return
	}
	var cursor uint64
	limit := 100
	for key, values := range query {
		if len(values) != 1 {
			writeError(w, http.StatusBadRequest, "repeated query parameter: "+key)
			return
		}
		value, err := strconv.ParseUint(values[0], 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid query parameter: "+key)
			return
		}
		switch key {
		case "after":
			cursor = value
		case "limit":
			if value == 0 || value > EventCapacity {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be 1–%d", EventCapacity))
				return
			}
			limit = int(value)
		default:
			writeError(w, http.StatusBadRequest, "unknown query parameter: "+key)
			return
		}
	}
	writeJSON(w, http.StatusOK, e.History(cursor, limit))
}

func (e *Engine) configHTTP(w http.ResponseWriter, _ *http.Request) {
	config, generation := e.Config()
	w.Header().Set("ETag", generationTag(generation))
	writeJSON(w, http.StatusOK, config.canonical())
}

func generationTag(generation uint64) string {
	return strconv.Quote(strconv.FormatUint(generation, 10))
}

func parseGeneration(tag string) (uint64, error) {
	if tag == "" {
		return 0, nil
	}
	if len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return 0, fmt.Errorf("If-Match must contain one quoted generation")
	}
	generation, err := strconv.ParseUint(tag[1:len(tag)-1], 10, 64)
	if err != nil || generation == 0 || generationTag(generation) != tag {
		return 0, fmt.Errorf("invalid If-Match generation")
	}
	return generation, nil
}

func (e *Engine) reloadHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowControlMutation(w, r) {
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "use application/json")
		return
	}
	expected, err := parseGeneration(r.Header.Get("If-Match"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	config, err := ReadV1(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	generation, err := e.Reload(config, expected)
	w.Header().Set("ETag", generationTag(generation))
	switch {
	case errors.Is(err, ErrGeneration):
		writeError(w, http.StatusPreconditionFailed, err.Error())
	case errors.Is(err, ErrBacklog):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, struct {
			Generation uint64 `json:"generation"`
		}{Generation: generation})
	}
}

// preflightHTTP is the read-only twin of reloadHTTP: it judges the candidate
// against the live generation and backlog without the control opt-in header,
// because the verdict itself never changes state.
func (e *Engine) preflightHTTP(w http.ResponseWriter, r *http.Request) {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "use application/json")
		return
	}
	expected, err := parseGeneration(r.Header.Get("If-Match"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	config, err := ReadV1(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	report := e.Preflight(config, expected)
	w.Header().Set("ETag", generationTag(report.Generation))
	writeJSON(w, http.StatusOK, report)
}

func allowControlMutation(w http.ResponseWriter, r *http.Request) bool {
	// A browser form or cross-origin fetch cannot set this header without a
	// successful CORS preflight. The loopback service does not grant CORS.
	if strings.TrimSpace(r.Header.Get("X-Fairlink-Control")) != "1" {
		writeError(w, http.StatusForbidden, "X-Fairlink-Control header required")
		return false
	}
	return true
}

func (e *Engine) pauseHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowControlMutation(w, r) {
		return
	}
	if err := e.Pause(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e *Engine) resumeHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowControlMutation(w, r) {
		return
	}
	if err := e.Resume(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
