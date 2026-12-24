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
	"strings"
	"sync"
	"time"
)

// StatusProvider supplies a fresh StatusResponse snapshot on demand.
// When verbose is true, range rules include per-port breakdowns for active or non-zero-traffic ports.
type StatusProvider func(verbose bool) StatusResponse

// Server serves GET /status over a local Unix domain socket with 0600 permissions.
type Server struct {
	socketPath string
	provider   StatusProvider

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

// SocketPath returns the configured Unix socket path.
func (s *Server) SocketPath() string {
	return s.socketPath
}

// Start creates parent directories, removes any stale/unresponsive socket file, binds the Unix domain socket
// with 0600 permissions, and begins serving GET /status in the background.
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
	enc := json.NewEncoder(w)
	_ = enc.Encode(resp)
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
