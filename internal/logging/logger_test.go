package logging

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewWithWriter_JSONAndCorrelationAttrs(t *testing.T) {
	var buf bytes.Buffer
	logger, err := NewWithWriter(Config{
		Level:  "debug",
		Format: "json",
	}, &buf)
	if err != nil {
		t.Fatalf("NewWithWriter failed: %v", err)
	}

	logger.Debug("stream opened",
		ConnID("conn-42"),
		StreamID(7),
		Rule("ssh-main"),
		Port(2222),
		RTTMs(12500*time.Microsecond),
	)

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", buf.String(), err)
	}
	if entry["msg"] != "stream opened" {
		t.Errorf("unexpected msg: %v", entry["msg"])
	}
	if entry["conn_id"] != "conn-42" {
		t.Errorf("unexpected conn_id: %v", entry["conn_id"])
	}
	if entry["stream_id"] != float64(7) {
		t.Errorf("unexpected stream_id: %v", entry["stream_id"])
	}
	if entry["rule"] != "ssh-main" {
		t.Errorf("unexpected rule: %v", entry["rule"])
	}
	if entry["port"] != float64(2222) {
		t.Errorf("unexpected port: %v", entry["port"])
	}
	if entry["rtt_ms"] != float64(12.5) {
		t.Errorf("unexpected rtt_ms: %v", entry["rtt_ms"])
	}
}

func TestNewWithWriter_TextFormatAndLevelFilter(t *testing.T) {
	var buf bytes.Buffer
	logger, err := NewWithWriter(Config{
		Level:  "warn",
		Format: "text",
	}, &buf)
	if err != nil {
		t.Fatalf("NewWithWriter failed: %v", err)
	}

	logger.Info("should be filtered")
	if buf.Len() != 0 {
		t.Fatalf("expected info log to be filtered at warn level, got: %q", buf.String())
	}

	logger.Warn("visible warning", Rule("web"))
	out := buf.String()
	if !strings.Contains(out, "visible warning") || !strings.Contains(out, "rule=web") {
		t.Fatalf("expected text log containing message and rule attr, got: %q", out)
	}
}

func TestNewWithWriter_InvalidConfig(t *testing.T) {
	var buf bytes.Buffer
	if _, err := NewWithWriter(Config{Level: "verbose", Format: "json"}, &buf); err == nil {
		t.Fatal("expected error for invalid log level")
	}
	if _, err := NewWithWriter(Config{Level: "info", Format: "xml"}, &buf); err == nil {
		t.Fatal("expected error for invalid log format")
	}
}

func TestNew_FileRotation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "gotunnel.log")
	logger, closer, err := New(Config{
		Level:      "info",
		Format:     "json",
		File:       logPath,
		MaxSizeMB:  10,
		MaxBackups: 2,
		MaxAgeDays: 7,
		Compress:   false,
	})
	if err != nil {
		t.Fatalf("New with file failed: %v", err)
	}
	if closer == nil {
		t.Fatal("expected non-nil closer when File is configured")
	}
	t.Cleanup(func() { _ = closer.Close() })

	logger.Info("hello file", Port(443))
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close failed: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("reading log file failed: %v", err)
	}
	if !strings.Contains(string(data), "hello file") {
		t.Fatalf("expected log file to contain message, got: %q", string(data))
	}
}
