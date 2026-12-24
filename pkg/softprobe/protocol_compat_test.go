// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisCanHandleRequiresRecognizedProtocol(t *testing.T) {
	handler := NewRedisProtocolHandler(DefaultConfig(), NewReplayRegistry(16, time.Minute), nil, nil)
	tests := []struct {
		name     string
		preamble []byte
		port     uint16
		want     bool
	}{
		{name: "resp array", preamble: []byte("*3\r\n$3\r"), port: 6379, want: true},
		{name: "inline ping", preamble: []byte("PING\r\n"), port: 6379, want: true},
		{name: "inline get", preamble: []byte("GET key"), port: 6379, want: true},
		{name: "empty on redis port", preamble: nil, port: 6379, want: true},
		{name: "tls hello", preamble: []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04}, port: 6379, want: false},
		{name: "unknown binary on redis port", preamble: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, port: 6379, want: false},
		{name: "http get on redis port", preamble: []byte("GET / HT"), port: 6379, want: false},
		{name: "unknown on other port", preamble: []byte("UNKNOWN!"), port: 12345, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, handler.CanHandle(tc.preamble, tc.port))
		})
	}
}

func TestPostgresUnrecognizedPreamblePassthrough(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, accErr := echoLn.Accept()
			if accErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 8)
				if _, rdErr := io.ReadFull(conn, buf); rdErr == nil {
					_, _ = conn.Write(append([]byte("echo:"), buf...))
				}
			}(c)
		}
	}()

	handler := NewPostgresProtocolHandler(
		DefaultConfig(),
		NewReplayRegistry(16, time.Minute),
		NewWriteContextTracker(16, time.Minute),
		nil,
		WithPostgresDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		}),
	)

	client, proxy := net.Pipe()
	defer client.Close()
	defer proxy.Close()

	oc := OutgoingConnectionContext{
		ClientConn: NewCountingConn(proxy),
		BufReader:  bufio.NewReader(proxy),
		OrigDst:    netip.MustParseAddrPort(echoLn.Addr().String()),
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- handler.HandleConnection(context.Background(), oc)
	}()

	_, err = io.WriteString(client, "ABCDEFGH")
	require.NoError(t, err)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, len("echo:ABCDEFGH"))
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	assert.Equal(t, "echo:ABCDEFGH", string(reply))

	_ = client.Close()
	select {
	case serveErr := <-errCh:
		assert.NoError(t, serveErr)
	case <-time.After(2 * time.Second):
		t.Fatal("postgres passthrough did not finish")
	}
}

func TestRuntimeUnknownProtocolPassthroughAndDiscovery(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, accErr := echoLn.Accept()
			if accErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, rdErr := bufio.NewReader(conn).ReadString('\n')
				if rdErr == nil {
					_, _ = io.WriteString(conn, "echo:"+line)
				}
			}(c)
		}
	}()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)
	cfg.UnknownProtocolPolicy = UnknownProtocolLog

	targetAddr := netip.MustParseAddrPort(echoLn.Addr().String())
	rt, err := NewRuntime(
		cfg,
		WithRuntimeCACertPath(""),
		WithRuntimeReplayRegistry(NewReplayRegistry(16, time.Minute)),
		WithRuntimeDataplaneBridge(NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))),
		WithRuntimeEgressTargetResolver(func(_ net.Addr) (EgressTarget, bool) {
			return EgressTarget{SockCookie: 123, AddrPort: targetAddr, PID: 456}, true
		}),
	)
	require.NoError(t, err)
	require.NoError(t, rt.Start(t.Context()))
	defer func() { _ = rt.Close() }()

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = io.WriteString(conn, "SECRETDATA\n")
	require.NoError(t, err)
	reply, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo:SECRETDATA", strings.TrimSpace(reply))
	_ = conn.Close()

	require.Eventually(t, func() bool {
		return len(rt.Status().UnknownProtocols) == 1
	}, 2*time.Second, 10*time.Millisecond)
	obs := rt.Status().UnknownProtocols[0]
	assert.Equal(t, uint32(456), obs.PID)
	assert.Equal(t, targetAddr.String(), obs.Destination)
	assert.Equal(t, targetAddr.Port(), obs.Port)
	assert.Equal(t, uint64(1), obs.Count)
	assert.NotContains(t, obs.Fingerprint, "SECRET")
}

func TestConfigUnknownProtocolPolicyValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.UnknownProtocolPolicy = "drop"
	require.ErrorContains(t, cfg.Validate(), "unknown_protocol_policy")
}
