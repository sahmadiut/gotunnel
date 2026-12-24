package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	minProbeTimeout     = 200 * time.Millisecond
	maxProbeTimeout     = 10 * time.Second
	defaultPingTimeout  = 3 * time.Second
	defaultTargetTimout = 2 * time.Second
)

// StatusProvider supplies a fresh StatusResponse snapshot on demand.
// When verbose is true, range rules include per-port breakdowns and per-session health details.
type StatusProvider func(verbose bool) StatusResponse

// PingHandler executes a single on-demand data-path echo probe (or probes all sessions).
type PingHandler func(ctx context.Context, timeout time.Duration, allSessions bool) PingResponse

// TargetCheckHandler executes an on-demand target reachability check across configured rules.
type TargetCheckHandler func(ctx context.Context, timeout time.Duration) TargetCheckResponse

// Server serves GET /status, GET /ping, and GET /ping/targets over a local Unix domain socket with 0600 permissions.
type Server struct {
	socketPath    string
	provider      StatusProvider
	pingHandler   PingHandler
	targetHandler TargetCheckHandler

	mu   sync.Mutex
	ln   net.Listener
	srv  *http.Server
	done chan struct{}
}

// NewServer constructs an AdminServer bound to socketPath.
func NewServer(socketPath string, provider StatusProvider) *Server {
	return &Server{
		socketPath: strings.TrimSpace(socketPath),
		provider:   provider,
	}
}

// SetPingHandlers registers optional handlers for GET /ping and GET /ping/targets.
func (s *Server) SetPingHandlers(pingFn PingHandler, targetFn TargetCheckHandler) {
	s.mu.Lock()
	s.pingHandler = pingFn
	s.targetHandler = targetFn
	s.mu.Unlock()
}

// SocketPath returns the configured Unix socket path.
func (s *Server) SocketPath() string {
	return s.socketPath
}

// Start creates parent directories, removes any stale/unresponsive socket file, binds the Unix domain socket
// with 0600 permissions, and begins serving GET /status, /ping, and /ping/targets in the background.
func (s *Server) Start() error {
	if s.socketPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o755); err != nil {
		return fmt.Errorf("create admin socket dir: %w", err)
	}
	if _, err := os.Stat(s.socketPath); err == nil {
		if IsSocketLive(s.socketPath) {
			return fmt.Errorf("admin unix socket %s is already in use by another running instance", s.socketPath)
		}
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale admin socket: %w", err)
		}
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen admin unix socket %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("chmod admin unix socket %s: %w", s.socketPath, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/ping", s.handlePing)
	mux.HandleFunc("/ping/targets", s.handlePingTargets)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
	}

	done := make(chan struct{})
	s.mu.Lock()
	s.ln = ln
	s.srv = srv
	s.done = done
	s.mu.Unlock()

	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	return nil
}

// ClampProbeTimeout clamps a client-supplied probe timeout into [200ms, 10s].
func ClampProbeTimeout(d, fallback time.Duration) time.Duration {
	if d <= 0 {
		d = fallback
	}
	if d < minProbeTimeout {
		return minProbeTimeout
	}
	if d > maxProbeTimeout {
		return maxProbeTimeout
	}
	return d
}

func parseTimeoutMsQuery(raw string, fallback time.Duration) time.Duration {
	if strings.TrimSpace(raw) == "" {
		return ClampProbeTimeout(fallback, fallback)
	}
	ms, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || ms <= 0 {
		return ClampProbeTimeout(fallback, fallback)
	}
	return ClampProbeTimeout(time.Duration(ms)*time.Millisecond, fallback)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query().Get("verbose")
	verbose := q == "1" || strings.EqualFold(q, "true")

	var resp StatusResponse
	if s.provider != nil {
		resp = s.provider(verbose)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	timeout := parseTimeoutMsQuery(r.URL.Query().Get("timeout_ms"), defaultPingTimeout)
	allQ := r.URL.Query().Get("all_sessions")
	allSessions := allQ == "1" || strings.EqualFold(allQ, "true")

	s.mu.Lock()
	fn := s.pingHandler
	s.mu.Unlock()

	var resp PingResponse
	if fn == nil {
		resp = PingResponse{OK: false, Unsupported: true, Error: "ping unsupported"}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), timeout+500*time.Millisecond)
		defer cancel()
		resp = fn(ctx, timeout, allSessions)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handlePingTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	timeout := parseTimeoutMsQuery(r.URL.Query().Get("timeout_ms"), defaultTargetTimout)

	s.mu.Lock()
	fn := s.targetHandler
	s.mu.Unlock()

	var resp TargetCheckResponse
	if fn == nil {
		resp = TargetCheckResponse{Unsupported: true, Error: "target check unsupported"}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), timeout+time.Second)
		defer cancel()
		resp = fn(ctx, timeout)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Close gracefully stops the HTTP server, closes the Unix listener, and removes the socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	done := s.done
	s.srv = nil
	s.ln = nil
	s.done = nil
	s.mu.Unlock()

	var firstErr error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if done != nil {
		<-done
	}
	if s.socketPath != "" {
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
