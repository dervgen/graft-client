package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// SSEEvent represents one Server-Sent Events frame.
type SSEEvent struct {
	ID    string
	Event string
	Data  string
	Retry int
}

// FormatSSEEvent encodes an SSE event frame while rejecting CR/LF injection inside
// single-line header fields (ID and Event) and properly prefixing multi-line Data.
func FormatSSEEvent(ev SSEEvent) ([]byte, error) {
	if strings.ContainsAny(ev.ID, "\r\n\x00") {
		return nil, errors.New("protocol: SSE id contains forbidden control character")
	}
	if strings.ContainsAny(ev.Event, "\r\n\x00") {
		return nil, errors.New("protocol: SSE event contains forbidden control character")
	}
	var buf bytes.Buffer
	if ev.ID != "" {
		buf.WriteString("id: ")
		buf.WriteString(ev.ID)
		buf.WriteByte('\n')
	}
	if ev.Event != "" {
		buf.WriteString("event: ")
		buf.WriteString(ev.Event)
		buf.WriteByte('\n')
	}
	if ev.Retry > 0 {
		fmt.Fprintf(&buf, "retry: %d\n", ev.Retry)
	}
	normalized := strings.ReplaceAll(ev.Data, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	for _, line := range lines {
		buf.WriteString("data: ")
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// WriteSSEJSON encodes payload as JSON and writes it as a single SSE event frame, flushing if supported.
func WriteSSEJSON(w io.Writer, id, eventName string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("protocol: marshal SSE payload %q: %w", eventName, err)
	}
	frame, err := FormatSSEEvent(SSEEvent{
		ID:    id,
		Event: eventName,
		Data:  string(raw),
	})
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return err
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	return nil
}

// ErrSSELineTooLong is returned when an incoming SSE frame line exceeds MaxSSELineBytes.
var ErrSSELineTooLong = errors.New("protocol: SSE line exceeds maximum size")

// SSEReader parses a streaming Server-Sent Events response with bounded line memory.
type SSEReader struct {
	r        *bufio.Reader
	maxLine  int
	maxEvent int
}

// NewSSEReader constructs a bounded SSEReader over r.
func NewSSEReader(r io.Reader) *SSEReader {
	return &SSEReader{
		r:        bufio.NewReaderSize(r, 16*1024),
		maxLine:  MaxSSELineBytes,
		maxEvent: MaxSSELineBytes * 2,
	}
}

func (s *SSEReader) readBoundedLine() (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := s.r.ReadLine()
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return string(buf), nil
			}
			return "", err
		}
		if len(buf)+len(frag) > s.maxLine {
			return "", ErrSSELineTooLong
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// Next reads the next complete SSE event frame, skipping comment lines and empty keepalives.
func (s *SSEReader) Next() (SSEEvent, error) {
	var (
		ev        SSEEvent
		dataLines []string
		dataBytes int
		hasField  bool
	)
	for {
		line, err := s.readBoundedLine()
		if err != nil {
			if errors.Is(err, io.EOF) && hasField {
				ev.Data = strings.Join(dataLines, "\n")
				return ev, nil
			}
			return SSEEvent{}, err
		}
		if line == "" {
			if hasField {
				ev.Data = strings.Join(dataLines, "\n")
				return ev, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, found := strings.Cut(line, ":")
		if !found {
			field = line
			val = ""
		} else if strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "id":
			if !strings.ContainsRune(val, '\x00') {
				ev.ID = val
				hasField = true
			}
		case "event":
			ev.Event = val
			hasField = true
		case "data":
			dataBytes += len(val) + 1
			if dataBytes > s.maxEvent {
				return SSEEvent{}, ErrSSELineTooLong
			}
			dataLines = append(dataLines, val)
			hasField = true
		case "retry":
			var retry int
			if _, scanErr := fmt.Sscanf(val, "%d", &retry); scanErr == nil && retry > 0 {
				ev.Retry = retry
				hasField = true
			}
		}
	}
}
