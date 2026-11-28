package control

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"fairlink/classify"
)

func (e *Engine) Explain(packet classify.PacketEnvelope) (classify.Explanation, error) {
	if err := packet.Validate(); err != nil {
		return classify.Explanation{}, err
	}
	e.mu.Lock()
	table := e.current.table
	e.mu.Unlock()
	// The captured table is immutable, so a large rule explanation does not
	// hold up admission or a configuration switch.
	return table.Explain(packet), nil
}

func (e *Engine) explainHTTP(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid classification query")
		return
	}
	packet, err := readFlowQuery(query)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	report, err := e.Explain(packet)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("ETag", generationTag(report.Match.Generation))
	writeJSON(w, http.StatusOK, report)
}

func readFlowQuery(query url.Values) (classify.PacketEnvelope, error) {
	packet := classify.PacketEnvelope{}
	for key, values := range query {
		if len(values) != 1 {
			return packet, fmt.Errorf("repeated classification parameter %q", key)
		}
		switch key {
		case "flow":
			packet.Flow = values[0]
		case "ingress":
			if !classify.ValidName(values[0]) {
				return packet, fmt.Errorf("invalid ingress name %q", values[0])
			}
			packet.Ingress = values[0]
		case "mark":
			mark, err := strconv.ParseUint(values[0], 10, 8)
			if err != nil || mark > classify.MaxMark {
				return packet, fmt.Errorf("mark must be between 0 and %d", classify.MaxMark)
			}
			packet.Mark = classify.Mark(mark)
		default:
			return packet, fmt.Errorf("unknown classification parameter %q", key)
		}
	}
	if packet.Flow == "" {
		return packet, fmt.Errorf("flow parameter is required")
	}
	return packet, nil
}
