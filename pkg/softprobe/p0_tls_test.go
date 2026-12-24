// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSPolicyEvaluation(t *testing.T) {
	policy, err := newTLSPolicy(TLSInterceptConfig{
		Mode:             TLSInterceptModeAllowlist,
		Hosts:            []string{"api.example.com", "*.svc.example.com", "10.0.0.8"},
		Ports:            []int{443, 8443},
		PassthroughHosts: []string{"bank.svc.example.com", "198.51.100.7"},
	})
	require.NoError(t, err)

	cases := []struct {
		name     string
		dst      string
		sni      string
		decision tlsDecision
	}{
		{"exact allowlist", "203.0.113.1:443", "api.example.com", tlsDecisionIntercept},
		{"case insensitive", "203.0.113.1:443", "API.Example.COM", tlsDecisionIntercept},
		{"wildcard allowlist", "203.0.113.1:443", "a.svc.example.com", tlsDecisionIntercept},
		{"wildcard nested", "203.0.113.1:8443", "a.b.svc.example.com", tlsDecisionIntercept},
		{"wildcard apex", "203.0.113.1:443", "svc.example.com", tlsDecisionNotAllowlisted},
		{"destination IP allowlist", "10.0.0.8:443", "", tlsDecisionIntercept},
		{"explicit passthrough wins", "203.0.113.1:443", "bank.svc.example.com", tlsDecisionPassthroughHost},
		{"allowlisted host on wrong port", "203.0.113.1:9443", "api.example.com", tlsDecisionPassthroughPort},
		{"not allowlisted", "203.0.113.1:443", "other.example.com", tlsDecisionNotAllowlisted},
		{"redis tls port not allowed", "203.0.113.1:6379", "redis.example.com", tlsDecisionPassthroughPort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := netip.MustParseAddrPort(tc.dst)
			assert.Equal(t, tc.decision, policy.evaluate(dst, tc.sni))
		})
	}

	allPolicy, err := newTLSPolicy(TLSInterceptConfig{
		Mode:             TLSInterceptModeAll,
		Ports:            []int{443},
		PassthroughHosts: []string{"*.exempt.example.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, tlsDecisionIntercept, allPolicy.evaluate(netip.MustParseAddrPort("203.0.113.1:443"), "any.example.com"))
	assert.Equal(t, tlsDecisionPassthroughHost, allPolicy.evaluate(netip.MustParseAddrPort("203.0.113.1:443"), "x.exempt.example.com"))

	defaultPolicy, err := newTLSPolicy(DefaultTLSInterceptConfig())
	require.NoError(t, err)
	assert.Equal(t, tlsDecisionNotAllowlisted, defaultPolicy.evaluate(netip.MustParseAddrPort("203.0.113.1:443"), "any.example.com"))
	assert.Equal(t, tlsDecisionPassthroughPort, defaultPolicy.evaluate(netip.MustParseAddrPort("203.0.113.1:8443"), "any.example.com"))
}

func TestPeekTLSClientHelloSNI(t *testing.T) {
	clientHello := captureClientHello(t, "spair.softprobe.ai")
	sni, ok := peekTLSClientHelloSNI(bufio.NewReaderSize(bytesReader(clientHello), defaultProxyBufSize), maxTLSClientHelloBytes)
	require.True(t, ok)
	assert.Equal(t, "spair.softprobe.ai", sni)

	noSNIHello := captureClientHelloWithoutSNI(t)
	sni, ok = peekTLSClientHelloSNI(bufio.NewReaderSize(bytesReader(noSNIHello), defaultProxyBufSize), maxTLSClientHelloBytes)
	require.True(t, ok)
	assert.Empty(t, sni)

	_, ok = peekTLSClientHelloSNI(bufio.NewReaderSize(bytesReader(clientHello[:len(clientHello)-5]), defaultProxyBufSize), maxTLSClientHelloBytes)
	assert.False(t, ok)

	_, ok = peekTLSClientHelloSNI(bufio.NewReaderSize(bytesReader(clientHello), defaultProxyBufSize), 16)
	assert.False(t, ok)

	require.False(t, isTLSHandshakeFailure(nil))
	require.False(t, isTLSHandshakeFailure(os.ErrNotExist))
	require.True(t, isTLSHandshakeFailure(tls.AlertError(42)))
}

func TestTLSInterceptAllowlistMITMAndDefaultPassthrough(t *testing.T) {
	upstreamCA, err := NewEphemeralCA()
	require.NoError(t, err)
	leaf, err := upstreamCA.LeafCertificateForHost("service.example")
	require.NoError(t, err)

	var hits atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	upstream.StartTLS()
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()
	upstreamPort := int(netip.MustParseAddrPort(upstreamAddr).Port())

	t.Run("allowlisted host is intercepted", func(t *testing.T) {
		rt := newTLSRuntime(t, upstreamAddr, func(cfg *Config) {
			cfg.TLSIntercept = TLSInterceptConfig{
				Mode:  TLSInterceptModeAllowlist,
				Hosts: []string{"service.example"},
				Ports: []int{upstreamPort},
			}
		}, WithUpstreamTLSConfig(&tls.Config{
			RootCAs:    upstreamCA.CertPool(),
			MinVersion: tls.VersionTLS12,
		}))

		conn, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
			RootCAs:    rt.CA().CertPool(),
			ServerName: "service.example",
			NextProtos: []string{"http/1.1"},
		})
		require.NoError(t, err)
		defer conn.Close()
		body := doTLSGet(t, conn, "service.example")
		assert.Equal(t, "upstream-ok", body)

		status := rt.Status()
		require.NotNil(t, status.TLS)
		assert.Equal(t, uint64(1), status.TLS.Intercepted)
		assert.True(t, status.TLS.CAReady)
		assert.NotEmpty(t, status.TLS.CAFingerprint)
	})

	t.Run("host outside allowlist is end-to-end passed through", func(t *testing.T) {
		rt := newTLSRuntime(t, upstreamAddr, func(cfg *Config) {
			cfg.TLSIntercept = TLSInterceptConfig{
				Mode:  TLSInterceptModeAllowlist,
				Hosts: []string{"other.example"},
				Ports: []int{upstreamPort},
			}
		})

		conn, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
			RootCAs:    upstreamCA.CertPool(),
			ServerName: "service.example",
			NextProtos: []string{"http/1.1"},
		})
		require.NoError(t, err)
		defer conn.Close()
		assert.Equal(t, "upstream-ok", doTLSGet(t, conn, "service.example"))

		status := rt.Status()
		require.NotNil(t, status.TLS)
		assert.Equal(t, uint64(1), status.TLS.Passthrough)
		assert.Equal(t, uint64(0), status.TLS.Intercepted)
	})

	t.Run("default policy passes through end to end", func(t *testing.T) {
		rt := newTLSRuntime(t, upstreamAddr, nil)

		conn, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
			RootCAs:    upstreamCA.CertPool(),
			ServerName: "service.example",
			NextProtos: []string{"http/1.1"},
		})
		require.NoError(t, err)
		defer conn.Close()
		assert.Equal(t, "upstream-ok", doTLSGet(t, conn, "service.example"))
		status := rt.Status()
		require.NotNil(t, status.TLS)
		assert.Equal(t, uint64(1), status.TLS.Passthrough)
		assert.Equal(t, uint64(0), status.TLS.Intercepted)
	})

	t.Run("passthrough host overrides allowlist", func(t *testing.T) {
		rt := newTLSRuntime(t, upstreamAddr, func(cfg *Config) {
			cfg.TLSIntercept = TLSInterceptConfig{
				Mode:             TLSInterceptModeAllowlist,
				Hosts:            []string{"service.example"},
				PassthroughHosts: []string{"service.example"},
				Ports:            []int{upstreamPort},
			}
		}, WithUpstreamTLSConfig(&tls.Config{RootCAs: upstreamCA.CertPool()}))

		conn, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
			RootCAs:    upstreamCA.CertPool(),
			ServerName: "service.example",
			NextProtos: []string{"http/1.1"},
		})
		require.NoError(t, err)
		defer conn.Close()
		assert.Equal(t, "upstream-ok", doTLSGet(t, conn, "service.example"))
		assert.Equal(t, uint64(0), rt.Status().TLS.Intercepted)
	})
}

func TestTLSHandshakeFailureBypassesFutureConnections(t *testing.T) {
	upstreamCA, err := NewEphemeralCA()
	require.NoError(t, err)
	leaf, err := upstreamCA.LeafCertificateForHost("service.example")
	require.NoError(t, err)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	upstream.StartTLS()
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()
	upstreamPort := int(netip.MustParseAddrPort(upstreamAddr).Port())

	rt := newTLSRuntime(t, upstreamAddr, func(cfg *Config) {
		cfg.TLSIntercept = TLSInterceptConfig{
			Mode:  TLSInterceptModeAllowlist,
			Hosts: []string{"service.example"},
			Ports: []int{upstreamPort},
		}
	}, WithUpstreamTLSConfig(&tls.Config{RootCAs: upstreamCA.CertPool()}))

	// The client trusts the real upstream CA, not the proxy CA: pinning/untrusted
	// client aborts the first MITM handshake.
	first, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	firstTLS := tls.Client(first, &tls.Config{
		RootCAs:    upstreamCA.CertPool(),
		ServerName: "service.example",
		NextProtos: []string{"http/1.1"},
	})
	require.Error(t, firstTLS.Handshake())
	_ = first.Close()

	require.Eventually(t, func() bool {
		status := rt.Status()
		return status.TLS != nil && status.TLS.BypassActive == 1 && status.TLS.HandshakeFailures == 1
	}, time.Second, 10*time.Millisecond)

	// The next connection is raw end-to-end TLS and succeeds.
	second, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
		RootCAs:    upstreamCA.CertPool(),
		ServerName: "service.example",
		NextProtos: []string{"http/1.1"},
	})
	require.NoError(t, err)
	defer second.Close()
	assert.Equal(t, "upstream-ok", doTLSGet(t, second, "service.example"))
	assert.Equal(t, 1, rt.Status().TLS.BypassActive)
	assert.Equal(t, uint64(1), rt.Status().TLS.PassthroughBypass)
}

func TestUpstreamTLSHandshakeFailureBypassesFutureConnections(t *testing.T) {
	upstreamCA, err := NewEphemeralCA()
	require.NoError(t, err)
	leaf, err := upstreamCA.LeafCertificateForHost("service.example")
	require.NoError(t, err)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
	upstream.StartTLS()
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().String()
	upstreamPort := int(netip.MustParseAddrPort(upstreamAddr).Port())

	// Proxy does not trust the upstream CA, so its upstream handshake fails.
	rt := newTLSRuntime(t, upstreamAddr, func(cfg *Config) {
		cfg.TLSIntercept = TLSInterceptConfig{
			Mode:  TLSInterceptModeAllowlist,
			Hosts: []string{"service.example"},
			Ports: []int{upstreamPort},
		}
	})

	first, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
		RootCAs:    rt.CA().CertPool(),
		ServerName: "service.example",
		NextProtos: []string{"http/1.1"},
	})
	require.NoError(t, err)
	_, _ = io.WriteString(first, "GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(first), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
	assert.Equal(t, ErrorCodeUpstreamErrorForTest, resp.Header.Get(HeaderSoftprobeError))
	_ = first.Close()

	require.Eventually(t, func() bool {
		status := rt.Status()
		return status.TLS != nil && status.TLS.UpstreamFailures == 1
	}, time.Second, 10*time.Millisecond)

	second, err := tls.Dial("tcp4", rt.EgressAddr().String(), &tls.Config{
		RootCAs:    upstreamCA.CertPool(),
		ServerName: "service.example",
		NextProtos: []string{"http/1.1"},
	})
	require.NoError(t, err)
	defer second.Close()
	assert.Equal(t, "upstream-ok", doTLSGet(t, second, "service.example"))
}

const ErrorCodeUpstreamErrorForTest = "UPSTREAM_ERROR"

func TestTLSServerSessionResumptionUsesSharedTicketKeys(t *testing.T) {
	ca, err := NewEphemeralCA()
	require.NoError(t, err)
	handler := NewHTTPProtocolHandler(DefaultConfig(), ca, nil, NewWriteContextTracker(0, 0), nil)
	defer handler.Close()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			raw, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			server := tls.Server(raw, handler.serverTLSConfigFor("127.0.0.1"))
			_ = server.Handshake()
			_ = server.Close()
		}
	}()

	cache := tls.NewLRUClientSessionCache(4)
	dial := func() *tls.Conn {
		conn, dialErr := tls.Dial("tcp4", ln.Addr().String(), &tls.Config{
			RootCAs:            ca.CertPool(),
			ServerName:         "resume.example",
			NextProtos:         []string{"http/1.1"},
			ClientSessionCache: cache,
			MaxVersion:         tls.VersionTLS12,
		})
		require.NoError(t, dialErr)
		return conn
	}

	first := dial()
	_ = first.Close()
	second := dial()
	defer second.Close()
	assert.True(t, second.ConnectionState().DidResume, "second connection should resume the TLS session")
	<-done
}

func TestLoadOrCreateCAPersistentFiles(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "ca.pem")
	keyFile := filepath.Join(dir, "ca-key.pem")

	first, err := LoadOrCreateCA(certFile, keyFile)
	require.NoError(t, err)
	keyInfo, err := os.Stat(keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm())
	certInfo, err := os.Stat(certFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), certInfo.Mode().Perm())

	second, err := LoadOrCreateCA(certFile, keyFile)
	require.NoError(t, err)
	assert.Equal(t, first.CAPEM(), second.CAPEM())
	assert.Equal(t, first.Fingerprint(), second.Fingerprint())
	assert.False(t, first.NotAfter().IsZero())

	leaf, err := second.LeafCertificateForHost("persisted.example")
	require.NoError(t, err)
	_, err = leaf.Leaf.Verify(x509VerifyOptionsForTest("persisted.example", first.CertPool()))
	require.NoError(t, err)

	singleCertDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(singleCertDir, "ca.pem"), first.CAPEM(), 0o644))
	_, err = LoadOrCreateCA(filepath.Join(singleCertDir, "ca.pem"), filepath.Join(singleCertDir, "missing-key.pem"))
	require.Error(t, err)

	badDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(badDir, "ca.pem"), []byte("not a pem"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(badDir, "ca-key.pem"), []byte("not a pem"), 0o600))
	_, err = LoadOrCreateCA(filepath.Join(badDir, "ca.pem"), filepath.Join(badDir, "ca-key.pem"))
	require.Error(t, err)
}

func TestRuntimeFallsBackToEphemeralCAOnInvalidPersistentFiles(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "ca.pem")
	keyFile := filepath.Join(dir, "ca-key.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("invalid"), 0o644))
	require.NoError(t, os.WriteFile(keyFile, []byte("invalid"), 0o600))

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)
	cfg.TLSIntercept.CACertFile = certFile
	cfg.TLSIntercept.CAKeyFile = keyFile

	rt, err := NewRuntime(cfg, WithRuntimeCACertPath(""))
	require.NoError(t, err)
	defer func() { _ = rt.Close() }()

	status := rt.Status()
	require.NotNil(t, status.TLS)
	assert.True(t, status.TLS.CAReady)
	assert.False(t, status.TLS.CAPersistent)
	assert.NotEmpty(t, status.TLS.CALastError)
}

func TestPostgresSSLRequestIsPassedThroughToUpstream(t *testing.T) {
	upstreamLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstreamLn.Close()

	received := make(chan []byte, 1)
	go func() {
		conn, acceptErr := upstreamLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		req := make([]byte, 8)
		if _, readErr := io.ReadFull(conn, req); readErr != nil {
			return
		}
		received <- req
		_, _ = conn.Write([]byte{'S'})
		_, _ = io.Copy(io.Discard, conn)
	}()

	handler := NewPostgresProtocolHandler(DefaultConfig(), nil, nil, nil, WithPostgresDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}))
	origDst := netip.MustParseAddrPort(upstreamLn.Addr().String())

	client, server := net.Pipe()
	counting := NewCountingConn(server)
	go func() {
		_ = handler.HandleConnection(t.Context(), OutgoingConnectionContext{
			ClientConn: counting,
			BufReader:  bufio.NewReaderSize(counting, defaultProxyBufSize),
			OrigDst:    origDst,
		})
		_ = server.Close()
	}()

	sslRequest := buildPGSSLRequestFrame()
	_, err = client.Write(sslRequest)
	require.NoError(t, err)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 1)
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	assert.Equal(t, byte('S'), reply[0])
	assert.Equal(t, sslRequest, <-received)
	assert.Equal(t, uint64(1), handler.Stats().DBTLSPassthrough.Load())
	_ = client.Close()
}

func TestMySQLTLSRequestIsPassedThroughToUpstream(t *testing.T) {
	upstreamLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstreamLn.Close()

	greeting := buildSyntheticMySQLGreeting()
	setMySQLGreetingCapability(t, greeting, mysqlCapSSL)
	clientHello := []byte("CLIENT-TLS-HELLO-BYTES")
	serverReply := []byte("SERVER-TLS-BYTES")

	upstreamReceived := make(chan []byte, 1)
	go func() {
		conn, acceptErr := upstreamLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(encodeMySQLWirePacket(0, greeting))
		_, _, raw, readErr := readMySQLWirePacket(conn)
		if readErr != nil {
			return
		}
		upstreamReceived <- raw
		buf := make([]byte, len(clientHello))
		if _, readErr = io.ReadFull(conn, buf); readErr != nil {
			return
		}
		upstreamReceived <- buf
		_, _ = conn.Write(serverReply)
		_, _ = io.Copy(io.Discard, conn)
	}()

	handler := NewMySQLProtocolHandler(DefaultConfig(), nil, nil, nil)
	origDst := netip.MustParseAddrPort(upstreamLn.Addr().String())

	clientConn, serverConn := net.Pipe()
	counting := NewCountingConn(serverConn)
	go func() {
		_ = handler.HandleConnection(t.Context(), OutgoingConnectionContext{
			ClientConn: counting,
			BufReader:  bufio.NewReaderSize(counting, defaultProxyBufSize),
			OrigDst:    origDst,
		})
		_ = serverConn.Close()
	}()

	clientReader := bufio.NewReader(clientConn)
	serverGreeting, _, _, err := readMySQLWirePacket(clientReader)
	require.NoError(t, err)
	assert.NotZero(t, serverGreetingCapabilities(t, serverGreeting)&mysqlCapSSL,
		"greeting must keep CLIENT_SSL advertised")

	sslRequest := make([]byte, 32)
	binary.LittleEndian.PutUint32(sslRequest[0:4], mysqlCapSSL)
	_, err = clientConn.Write(encodeMySQLWirePacket(1, sslRequest))
	require.NoError(t, err)

	require.Equal(t, encodeMySQLWirePacket(1, sslRequest), <-upstreamReceived)
	_, err = clientConn.Write(clientHello)
	require.NoError(t, err)
	require.Equal(t, clientHello, <-upstreamReceived)

	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, len(serverReply))
	_, err = io.ReadFull(clientReader, reply)
	require.NoError(t, err)
	assert.Equal(t, serverReply, reply)
	assert.Equal(t, uint64(1), handler.Stats().DBTLSPassthrough.Load())
	_ = clientConn.Close()
}

func newTLSRuntime(t *testing.T, upstreamAddr string, mutate func(*Config), httpOpts ...HTTPHandlerOption) *Runtime {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)
	cfg.RecordRate = 1.0
	if mutate != nil {
		mutate(&cfg)
	}
	targetAddr := netip.MustParseAddrPort(upstreamAddr)
	allOpts := []RuntimeOption{
		WithRuntimeCACertPath(""),
		WithRuntimeReplayRegistry(NewReplayRegistry(16, time.Minute)),
		WithRuntimeDataplaneBridge(NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))),
		WithRuntimeEgressTargetResolver(func(_ net.Addr) (EgressTarget, bool) {
			return EgressTarget{SockCookie: 55, AddrPort: targetAddr, PID: 11}, true
		}),
	}
	if len(httpOpts) > 0 {
		allOpts = append(allOpts, WithRuntimeHTTPHandlerOptions(httpOpts...))
	}
	rt, err := NewRuntime(cfg, allOpts...)
	require.NoError(t, err)
	require.NoError(t, rt.Start(t.Context()))
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func doTLSGet(t *testing.T, conn *tls.Conn, host string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return string(body)
}

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	return captureTLSClientHello(t, func(cfg *tls.Config) {
		cfg.ServerName = serverName
	})
}

func captureClientHelloWithoutSNI(t *testing.T) []byte {
	t.Helper()
	return captureTLSClientHello(t, func(cfg *tls.Config) {
		cfg.ServerName = ""
		cfg.InsecureSkipVerify = true
	})
}

func captureTLSClientHello(t *testing.T, configure func(*tls.Config)) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	cfg := &tls.Config{NextProtos: []string{"http/1.1"}}
	configure(cfg)
	go func() {
		_ = tls.Client(clientConn, cfg).Handshake()
	}()

	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [5]byte
	_, err := io.ReadFull(serverConn, hdr[:])
	require.NoError(t, err)
	require.Equal(t, byte(tlsRecordTypeHandshake), hdr[0])
	recordLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recordLen)
	_, err = io.ReadFull(serverConn, body)
	require.NoError(t, err)
	return append(hdr[:], body...)
}

func bytesReader(data []byte) io.Reader {
	return strings.NewReader(string(data))
}

func x509VerifyOptionsForTest(dnsName string, roots *x509.CertPool) x509.VerifyOptions {
	return x509.VerifyOptions{
		DNSName:   dnsName,
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func setMySQLGreetingCapability(t *testing.T, greeting []byte, capability uint32) {
	t.Helper()
	pos := mysqlGreetingCapabilitiesOffset(t, greeting)
	caps := uint32(binary.LittleEndian.Uint16(greeting[pos:pos+2])) |
		uint32(binary.LittleEndian.Uint16(greeting[pos+5:pos+7]))<<16
	caps |= capability
	binary.LittleEndian.PutUint16(greeting[pos:pos+2], uint16(caps&0xffff))
	binary.LittleEndian.PutUint16(greeting[pos+5:pos+7], uint16(caps>>16))
}

func serverGreetingCapabilities(t *testing.T, greeting []byte) uint32 {
	t.Helper()
	pos := mysqlGreetingCapabilitiesOffset(t, greeting)
	return uint32(binary.LittleEndian.Uint16(greeting[pos:pos+2])) |
		uint32(binary.LittleEndian.Uint16(greeting[pos+5:pos+7]))<<16
}

func mysqlGreetingCapabilitiesOffset(t *testing.T, greeting []byte) int {
	t.Helper()
	require.NotEmpty(t, greeting)
	require.Equal(t, byte(0x0a), greeting[0])
	_, pos, ok := readCString(greeting, 1)
	require.True(t, ok)
	pos += 4 + 8 + 1
	require.LessOrEqual(t, pos+7, len(greeting))
	return pos
}

func TestTLSInterceptConfigDefaultsValidationAndIsolation(t *testing.T) {
	cfg := DefaultConfig()
	assert.Equal(t, TLSInterceptModeAllowlist, cfg.TLSIntercept.Mode)
	assert.Equal(t, []int{443}, cfg.TLSIntercept.Ports)
	assert.Equal(t, DefaultHTTPStreamIdleTimeout, cfg.HTTPStreamIdleTimeout)

	raw := Config{Enabled: true, AppID: "app"}
	resolved := raw.WithDefaults()
	assert.Equal(t, TLSInterceptModeAllowlist, resolved.TLSIntercept.Mode)
	assert.Equal(t, []int{443}, resolved.TLSIntercept.Ports)
	assert.Equal(t, DefaultHTTPStreamIdleTimeout, resolved.HTTPStreamIdleTimeout)

	inputHosts := []string{"api.example.com"}
	input := Config{
		Enabled: true,
		AppID:   "app",
		TLSIntercept: TLSInterceptConfig{
			Hosts: inputHosts,
			Ports: []int{443},
		},
	}
	normalized := input.WithDefaults()
	inputHosts[0] = "mutated.example.com"
	assert.Equal(t, []string{"api.example.com"}, normalized.TLSIntercept.Hosts)

	base := DefaultConfig()
	base.Enabled = true
	invalid := []TLSInterceptConfig{
		{Mode: "drop", Ports: []int{443}},
		{Mode: "allowlist", Hosts: []string{"*.bad*host"}, Ports: []int{443}},
		{Mode: "allowlist", Ports: []int{0}},
		{Mode: "allowlist", Ports: []int{443}, CACertFile: "/tmp/ca.pem"},
		{Mode: "allowlist", Ports: []int{443}, CAKeyFile: "/tmp/ca-key.pem"},
	}
	for _, tlsCfg := range invalid {
		bad := base
		bad.TLSIntercept = tlsCfg
		require.ErrorContains(t, bad.Validate(), "tls_intercept")
	}
	negativeIdle := base
	negativeIdle.HTTPStreamIdleTimeout = -time.Second
	require.ErrorContains(t, negativeIdle.Validate(), "http_stream_idle_timeout")

	valid := base
	valid.TLSIntercept = TLSInterceptConfig{
		Mode:             TLSInterceptModeAll,
		Hosts:            []string{"api.example.com", "*.example.com", "10.0.0.1"},
		Ports:            []int{443, 8443},
		PassthroughHosts: []string{"pay.example.com"},
		CACertFile:       "/etc/softprobe/ca.pem",
		CAKeyFile:        "/etc/softprobe/ca-key.pem",
	}
	require.NoError(t, valid.Validate())
}
