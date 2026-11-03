package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Tunnel states reported in the status file.
const (
	stateStarting = "starting"
	stateUp       = "up"
	stateFailed   = "failed"
	stateStopped  = "stopped"
)

// tunnelState is one tunnel's externally visible state. CrimsonX polls the file
// (and also probes the socks port) to learn when a tunnel is usable, which port
// it listens on and what the server assigned.
type tunnelState struct {
	Tag         string    `json:"tag"`
	State       string    `json:"state"`
	Server      string    `json:"server"`
	Listen      string    `json:"listen,omitempty"`
	Bind        string    `json:"bind,omitempty"`
	Auth        string    `json:"auth,omitempty"`
	LocalIP     string    `json:"local_ip,omitempty"`
	LocalIP6    string    `json:"local_ip6,omitempty"`
	DNS         []string  `json:"dns,omitempty"`
	HandshakeMS int64     `json:"handshake_ms,omitempty"`
	Error       string    `json:"error,omitempty"`
	Updated     time.Time `json:"updated"`
}

// statusDoc is the whole file.
type statusDoc struct {
	PID     int           `json:"pid"`
	Started time.Time     `json:"started"`
	Tunnels []tunnelState `json:"tunnels"`
}

// statusWriter keeps the status file in sync with the live tunnels. Writes are
// atomic (temp file + rename) so a reader never sees a half-written document,
// and the whole thing is best-effort: a status write must never fail a tunnel.
type statusWriter struct {
	mu   sync.Mutex
	path string
	doc  statusDoc
}

func newStatusWriter(path string, tags []string) *statusWriter {
	w := &statusWriter{path: path}
	if path == "" {
		return w
	}
	w.doc = statusDoc{
		PID:     os.Getpid(),
		Started: time.Now().UTC(),
		Tunnels: make([]tunnelState, len(tags)),
	}
	for i, tag := range tags {
		w.doc.Tunnels[i] = tunnelState{Tag: tag, State: stateStarting}
	}
	w.flushLocked()
	return w
}

// set replaces the state of the tunnel at index i and rewrites the file.
func (w *statusWriter) set(index int, state tunnelState) {
	if w == nil || w.path == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if index < 0 || index >= len(w.doc.Tunnels) {
		return
	}
	if state.Tag == "" {
		state.Tag = w.doc.Tunnels[index].Tag
	}
	state.Updated = time.Now().UTC()
	w.doc.Tunnels[index] = state
	w.flushLocked()
}

// all returns a snapshot copy of the tunnel states.
func (w *statusWriter) all() []tunnelState {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]tunnelState, len(w.doc.Tunnels))
	copy(out, w.doc.Tunnels)
	return out
}

func (w *statusWriter) flushLocked() {
	raw, err := json.MarshalIndent(w.doc, "", "  ")
	if err != nil {
		return
	}
	tmp := w.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return
	}
	// On Windows os.Rename maps to MoveFileEx(REPLACE_EXISTING); a transient
	// sharing violation (an antivirus scanning the file) retries once.
	if err := os.Rename(tmp, w.path); err != nil {
		time.Sleep(30 * time.Millisecond)
		if err := os.Rename(tmp, w.path); err != nil {
			_ = os.Remove(tmp)
		}
	}
}
