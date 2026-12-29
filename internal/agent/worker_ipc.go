package agent

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/dervgen/graft-common/redact"
)

const (
	// IPCProtocolVersion versions the supervisor <-> _worker NDJSON protocol.
	IPCProtocolVersion = 1
	// MaxIPCFrameBytes caps a single NDJSON line between supervisor and worker.
	MaxIPCFrameBytes = 256 * 1024
	// WorkerStderrRingBytes caps the redacted stderr ring buffer captured per worker.
	WorkerStderrRingBytes = 64 * 1024

	// ExitCodeAuthFatal stops supervisor restart loop and marks auth_required.
	ExitCodeAuthFatal = 78
	// ExitCodeQuotaExceeded stops supervisor restart loop and marks quota_exceeded.
	ExitCodeQuotaExceeded = 79
	// ExitCodeConfigInvalid stops supervisor restart loop on unrecoverable config error.
	ExitCodeConfigInvalid = 80
)

// WorkerFrame is one newline-delimited JSON message exchanged over worker stdin/stdout.
type WorkerFrame struct {
	UpdateStatus            *UpdateStatusSnapshot `json:"update_status,omitempty"`
	UpdateConfig            *AutoUpdateConfig     `json:"update_config,omitempty"`
	ServerCaps              map[string]any        `json:"server_caps,omitempty"`
	Type                    string                `json:"type"`
	Role                    string                `json:"role,omitempty"`
	BinarySHA256            string                `json:"binary_sha256,omitempty"`
	WorkerVersion           string                `json:"worker_version,omitempty"`
	RunState                string                `json:"run_state,omitempty"`
	Token                   string                `json:"token,omitempty"`
	RecommendedAgentVersion string                `json:"recommended_agent_version,omitempty"`
	Error                   string                `json:"error,omitempty"`
	ToVersion               string                `json:"to_version,omitempty"`
	MinAgentVersion         string                `json:"min_agent_version,omitempty"`
	TaskID                  string                `json:"task_id,omitempty"`
	TaskIDs                 []string              `json:"task_ids,omitempty"`
	Payload                 []byte                `json:"payload,omitempty"`
	ActiveCalls             int                   `json:"active_calls,omitempty"`
	RunningTasks            int                   `json:"running_tasks,omitempty"`
	DeadlineMS              int64                 `json:"deadline_ms,omitempty"`
	Seq                     int64                 `json:"seq,omitempty"`
	PID                     int                   `json:"pid,omitempty"`
	ProtocolVersion         int                   `json:"protocol_version,omitempty"`
	OK                      bool                  `json:"ok,omitempty"`
}

// IPCConn wraps stdin/stdout NDJSON framing with mutex-serialized writes and strict line bounds.
type IPCConn struct {
	r   *bufio.Reader
	w   io.Writer
	wMu sync.Mutex
}

// NewIPCConn constructs a bounded NDJSON IPCConn.
func NewIPCConn(r io.Reader, w io.Writer) *IPCConn {
	return &IPCConn{
		r: bufio.NewReaderSize(r, 64*1024),
		w: w,
	}
}

// Send marshals and writes one NDJSON frame, enforcing MaxIPCFrameBytes.
func (c *IPCConn) Send(f WorkerFrame) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(raw)+1 > MaxIPCFrameBytes {
		return fmt.Errorf("worker_ipc: frame size %d exceeds %d bytes", len(raw)+1, MaxIPCFrameBytes)
	}
	raw = append(raw, '\n')
	c.wMu.Lock()
	defer c.wMu.Unlock()
	_, err = c.w.Write(raw)
	return err
}

// Recv reads and decodes one NDJSON frame, enforcing MaxIPCFrameBytes.
func (c *IPCConn) Recv() (WorkerFrame, error) {
	line, err := readBoundedIPCFrame(c.r, MaxIPCFrameBytes)
	if err != nil {
		return WorkerFrame{}, err
	}
	var f WorkerFrame
	if err := json.Unmarshal(line, &f); err != nil {
		return WorkerFrame{}, fmt.Errorf("worker_ipc: decode frame: %w", err)
	}
	return f, nil
}

func readBoundedIPCFrame(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(frag) > limit {
			return nil, errors.New("worker_ipc: frame exceeds 256 KiB limit")
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

// RedactedStderrRing retains the trailing 64 KiB of redacted worker stderr output.
type RedactedStderrRing struct {
	redactor *redact.Redactor
	buf      []byte
	max      int
	mu       sync.Mutex
}

// NewRedactedStderrRing creates a bounded stderr ring buffer.
func NewRedactedStderrRing(maxBytes int, redactor *redact.Redactor) *RedactedStderrRing {
	if maxBytes <= 0 {
		maxBytes = WorkerStderrRingBytes
	}
	return &RedactedStderrRing{
		max:      maxBytes,
		redactor: redactor,
	}
}

// Write implements io.Writer, trimming older bytes when the ring is full.
func (r *RedactedStderrRing) Write(p []byte) (int, error) {
	n := len(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	if n >= r.max {
		r.buf = append([]byte(nil), p[n-r.max:]...)
		return n, nil
	}
	if len(r.buf)+n > r.max {
		drop := len(r.buf) + n - r.max
		r.buf = append([]byte(nil), r.buf[drop:]...)
	}
	r.buf = append(r.buf, p...)
	return n, nil
}

// String returns the redacted trailing stderr text.
func (r *RedactedStderrRing) String() string {
	r.mu.Lock()
	raw := string(r.buf)
	r.mu.Unlock()
	if r.redactor != nil {
		raw = r.redactor.RedactString(raw)
	}
	return strings.TrimSpace(raw)
}

// truncateTailSnippet retains up to the trailing limit bytes of raw (trimmed),
// advancing to a valid UTF-8 rune boundary and prefixing "...(truncated)" when trimmed.
func truncateTailSnippet(raw []byte, limit int) string {
	s := strings.TrimSpace(string(raw))
	if limit <= 0 || len(s) <= limit {
		return s
	}
	start := len(s) - limit
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return "...(truncated)" + s[start:]
}

// BinarySHA256 returns the lowercase hex SHA-256 digest of path (empty string on error).
func BinarySHA256(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
