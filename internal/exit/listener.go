package exit

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

type exitTunnelListener struct {
	client  *Client
	tlsCfg  *tls.Config
	nonce   *gtcrypto.NonceCache
	tcpLn   net.Listener
	icmpLn  *link.ICMPListener
	httpsLn *link.HTTPSListener
	seq     atomic.Uint64
}

func buildExitTLSConfig(tcfg config.ExitTLSConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(tcfg.CertFile, tcfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load exit TLS certificate: %w", err)
	}
	echKeys, err := gtcrypto.BuildServerECHKeys(tcfg.ECHConfigList, tcfg.ECHPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("build exit ECH keys: %w", err)
	}
	return &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: echKeys,
	}, nil
}

func (c *Client) startDirectListener(ctx context.Context) error {
	tlsCfg, err := buildExitTLSConfig(c.cfg.TLS)
	if err != nil {
		return err
	}
	ln := &exitTunnelListener{
		client: c,
		tlsCfg: tlsCfg,
		nonce: gtcrypto.NewNonceCache(
			65536,
			240*time.Second,
			nil,
		),
	}
	if config.IsICMP(c.cfg.Link.Transport) {
		icmpLn, err := link.ListenICMP([]byte(c.cfg.Auth.Secret), c.cfg.Link.ICMPMTU)
		if err != nil {
			return err
		}
		ln.icmpLn = icmpLn
	} else if config.IsHTTPS(c.cfg.Link.Transport) {
		httpsLn, err := link.ListenHTTPS(c.cfg.Listen.TunnelAddr, link.HTTPSOptions{
			Secret:    []byte(c.cfg.Auth.Secret),
			Path:      c.cfg.Link.HTTPPath,
			ChunkSize: c.cfg.Link.HTTPChunkSize,
			TLSConfig: link.HTTPSOriginTLSConfig(tlsCfg.Certificates),
		})
		if err != nil {
			return err
		}
		ln.httpsLn = httpsLn
	} else {
		tcpLn, err := transport.NewListenConfig(transport.SocketOptions{
			TCPUserTimeout:    c.cfg.Resilience.TCPUserTimeout.Std(),
			KeepAliveIdle:     c.cfg.Resilience.TCPKeepaliveIdle.Std(),
			KeepAliveInterval: c.cfg.Resilience.TCPKeepaliveInterval.Std(),
			KeepAliveCount:    c.cfg.Resilience.TCPKeepaliveCount,
		}).Listen(ctx, "tcp", c.cfg.Listen.TunnelAddr)
		if err != nil {
			return fmt.Errorf("listen exit tunnel addr %s: %w", c.cfg.Listen.TunnelAddr, err)
		}
		ln.tcpLn = tcpLn
	}
	c.directLn = ln
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ln.serve(ctx)
	}()
	return nil
}

func (ln *exitTunnelListener) serve(ctx context.Context) {
	for {
		var (
			raw net.Conn
			err error
		)
		if ln.icmpLn != nil {
			raw, err = ln.icmpLn.Accept()
		} else if ln.httpsLn != nil {
			raw, err = ln.httpsLn.Accept()
		} else {
			raw, err = ln.tcpLn.Accept()
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		ln.client.wg.Add(1)
		go func(conn net.Conn) {
			defer ln.client.wg.Done()
			ln.handle(ctx, conn)
		}(raw)
	}
}

func (ln *exitTunnelListener) handle(ctx context.Context, raw net.Conn) {
	tlsConn := tls.Server(raw, ln.tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return
	}
	cs := tlsConn.ConnectionState()
	if !cs.ECHAccepted || cs.ServerName != ln.client.cfg.TLS.InnerSNI {
		_ = tlsConn.Close()
		return
	}
	_, _, err := gtcrypto.ServerHandshake(tlsConn, &cs, gtcrypto.ServerAuthConfig{
		Secret:       []byte(ln.client.cfg.Auth.Secret),
		MaxClockSkew: 120 * time.Second,
		AuthTimeout:  ln.client.cfg.Pool.DialTimeout.Std(),
		NonceCache:   ln.nonce,
	})
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	activity := mux.NewActivityTracker()
	actConn := mux.WrapActivityConn(tlsConn, activity)
	sess, err := mux.NewClient(actConn, mux.Config{
		Engine:            ln.client.cfg.Pool.Mux,
		KeepAliveInterval: ln.client.cfg.Resilience.SmuxKeepaliveInterval.Std(),
		KeepAliveTimeout:  ln.client.cfg.Resilience.SmuxKeepaliveTimeout.Std(),
		MaxReceiveBuffer:  ln.client.cfg.Performance.SmuxMaxRecvBuffer,
		MaxStreamBuffer:   ln.client.cfg.Performance.SmuxMaxStreamBuffer,
		MaxFrameSize:      ln.client.cfg.Performance.SmuxMaxFrameSize,
	})
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	sess = mux.WithActivity(sess, activity)

	id := fmt.Sprintf("in-%d", ln.seq.Add(1))
	pool, _ := ln.client.pool.(*AcceptPool)
	if pool == nil {
		_ = sess.Close()
		return
	}
	pool.Add(id, sess)
	defer func() {
		pool.Remove(id)
		_ = sess.Close()
	}()
	ln.client.serveSlot(ctx, 0, sess)
}

func (ln *exitTunnelListener) Close() error {
	if ln == nil {
		return nil
	}
	if ln.icmpLn != nil {
		return ln.icmpLn.Close()
	}
	if ln.httpsLn != nil {
		return ln.httpsLn.Close()
	}
	if ln.tcpLn != nil {
		return ln.tcpLn.Close()
	}
	return nil
}
