package mux

import (
	"fmt"
	"net"

	"github.com/xtaci/smux"
)

type smuxSession struct {
	sess *smux.Session
}

func buildSmuxConfig(cfg Config) (*smux.Config, error) {
	sc := smux.DefaultConfig()
	sc.Version = 2
	sc.KeepAliveInterval = cfg.KeepAliveInterval
	sc.KeepAliveTimeout = cfg.KeepAliveTimeout
	sc.MaxReceiveBuffer = cfg.MaxReceiveBuffer
	sc.MaxStreamBuffer = cfg.MaxStreamBuffer
	sc.MaxFrameSize = cfg.MaxFrameSize
	if err := smux.VerifyConfig(sc); err != nil {
		return nil, fmt.Errorf("invalid smux config: %w", err)
	}
	return sc, nil
}

func newSmuxClient(conn net.Conn, cfg Config) (MuxSession, error) {
	sc, err := buildSmuxConfig(cfg)
	if err != nil {
		return nil, err
	}
	sess, err := smux.Client(conn, sc)
	if err != nil {
		return nil, fmt.Errorf("smux client: %w", err)
	}
	return &smuxSession{sess: sess}, nil
}

func newSmuxServer(conn net.Conn, cfg Config) (MuxSession, error) {
	sc, err := buildSmuxConfig(cfg)
	if err != nil {
		return nil, err
	}
	sess, err := smux.Server(conn, sc)
	if err != nil {
		return nil, fmt.Errorf("smux server: %w", err)
	}
	return &smuxSession{sess: sess}, nil
}

func (s *smuxSession) OpenStream() (MuxStream, error) {
	return s.sess.OpenStream()
}

func (s *smuxSession) AcceptStream() (MuxStream, error) {
	return s.sess.AcceptStream()
}

func (s *smuxSession) NumStreams() int {
	return s.sess.NumStreams()
}

func (s *smuxSession) IsClosed() bool {
	return s.sess.IsClosed()
}

func (s *smuxSession) Close() error {
	return s.sess.Close()
}
