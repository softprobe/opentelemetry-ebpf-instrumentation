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
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type panicTestHandler struct {
	port  uint16
	stats EgressStats
}

func (h *panicTestHandler) Name() string { return "panic-test" }

func (h *panicTestHandler) CanHandle(_ []byte, origPort uint16) bool {
	return origPort == h.port
}

func (h *panicTestHandler) HandleConnection(_ context.Context, _ OutgoingConnectionContext) error {
	panic("synthetic handler panic")
}

func (h *panicTestHandler) Stats() *EgressStats { return &h.stats }

type echoTestHandler struct {
	port  uint16
	stats EgressStats
}

func (h *echoTestHandler) Name() string { return "echo-test" }

func (h *echoTestHandler) CanHandle(_ []byte, origPort uint16) bool {
	return origPort == h.port
}

func (h *echoTestHandler) HandleConnection(_ context.Context, oc OutgoingConnectionContext) error {
	line, err := oc.BufReader.ReadString('\n')
	if err != nil {
		return err
	}
	_, err = io.WriteString(oc.ClientConn, "ok:"+line)
	return err
}

func (h *echoTestHandler) Stats() *EgressStats { return &h.stats }

func TestRuntimeEgressHandlerPanicIsolationAndFuse(t *testing.T) {
	egressPort := reserveFreePort(t)
	bridge := NewDataplaneBridge(NewWriteContextTracker(32, time.Minute))
	dp := &fakeDataplane{}
	require.NoError(t, bridge.AttachDataplane(dp))

	var targetPort atomic.Uint32
	targetPort.Store(9999)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = egressPort

	rt, err := NewRuntime(
		cfg,
		WithRuntimeCACertPath(""),
		WithRuntimeReplayRegistry(NewReplayRegistry(16, time.Minute)),
		WithRuntimeDataplaneBridge(bridge),
		WithRuntimeEgressTargetResolver(func(_ net.Addr) (EgressTarget, bool) {
			return EgressTarget{
				SockCookie: 77,
				AddrPort:   netip.AddrPortFrom(netip.MustParseAddr("10.0.0.9"), uint16(targetPort.Load())),
				PID:        42,
			}, true
		}),
	)
	require.NoError(t, err)

	panicHandler := &panicTestHandler{port: 9999}
	echoHandler := &echoTestHandler{port: 8888}
	rt.RegisterProtocolHandler(echoHandler)
	rt.RegisterProtocolHandler(panicHandler)

	require.NoError(t, rt.Start(t.Context()))
	defer func() { _ = rt.Close() }()

	require.Eventually(t, func() bool {
		reports := dp.healthReports()
		return len(reports) > 0 && reports[len(reports)-1]
	}, 2*time.Second, 10*time.Millisecond)

	roundTrip := func() (string, error) {
		conn, dialErr := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
		if dialErr != nil {
			return "", dialErr
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, writeErr := io.WriteString(conn, "PINGDATA\n"); writeErr != nil {
			return "", writeErr
		}
		line, readErr := bufio.NewReader(conn).ReadString('\n')
		if readErr != nil {
			return line, readErr
		}
		return strings.TrimSpace(line), nil
	}

	_, err = roundTrip()
	require.Error(t, err, "panic must close only the current connection")
	assert.Equal(t, uint64(1), panicHandler.stats.Panics.Load())
	assert.Equal(t, uint64(0), echoHandler.stats.Panics.Load())

	targetPort.Store(8888)
	reply, err := roundTrip()
	require.NoError(t, err)
	assert.Equal(t, "ok:PINGDATA", reply, "runtime must keep serving other handlers after a panic")

	targetPort.Store(9999)
	for range 4 {
		_, err = roundTrip()
		require.Error(t, err)
	}
	require.Equal(t, uint64(5), panicHandler.stats.Panics.Load())

	require.Eventually(t, func() bool {
		reports := dp.healthReports()
		return len(reports) > 0 && !reports[len(reports)-1]
	}, 2*time.Second, 10*time.Millisecond, "repeated panics must fail open through the proxy health bridge")

	reportsAfterFuse := dp.healthReports()
	time.Sleep(defaultProxyHealthInterval + 100*time.Millisecond)
	assert.Equal(t, len(reportsAfterFuse), len(dp.healthReports()),
		"heartbeat must not re-enable a fused dataplane")
}

func TestIngressConnectionPanicIsolation(t *testing.T) {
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

	var calls atomic.Int32
	panicCh := make(chan string, 1)
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1

	l := NewIngressListener(
		cfg,
		NewReplayRegistry(16, time.Minute),
		nil,
		NewDataplaneBridge(nil),
		WithIngressTargetResolver(func(_ net.Conn) (string, error) {
			if calls.Add(1) == 1 {
				panic("synthetic ingress panic")
			}
			return echoLn.Addr().String(), nil
		}),
	)
	l.onPanic = func(component string) {
		select {
		case panicCh <- component:
		default:
		}
	}
	require.NoError(t, l.Start(t.Context()))
	defer func() { _ = l.Close() }()

	first, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	require.NoError(t, err)
	_ = first.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(first, "ping\n")
	buf := make([]byte, 16)
	_, readErr := first.Read(buf)
	require.Error(t, readErr)
	_ = first.Close()
	select {
	case component := <-panicCh:
		assert.Equal(t, "ingress-conn", component)
	case <-time.After(time.Second):
		t.Fatal("expected ingress connection panic callback")
	}

	second, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	require.NoError(t, err)
	defer second.Close()
	_ = second.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = io.WriteString(second, "ping\n")
	require.NoError(t, err)
	reply, err := bufio.NewReader(second).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo:ping", strings.TrimSpace(reply))
}

type eofTestConn struct{}

func (eofTestConn) Read([]byte) (int, error)        { return 0, io.EOF }
func (eofTestConn) Write(p []byte) (int, error)     { return len(p), nil }
func (eofTestConn) Close() error                    { return nil }
func (eofTestConn) LocalAddr() net.Addr             { return nil }
func (eofTestConn) RemoteAddr() net.Addr            { return nil }
func (eofTestConn) SetDeadline(time.Time) error     { return nil }
func (eofTestConn) SetReadDeadline(time.Time) error { return nil }
func (eofTestConn) SetWriteDeadline(time.Time) error {
	return nil
}

type panicTestReader struct{}

func (panicTestReader) Read([]byte) (int, error) {
	panic("synthetic splice reader panic")
}

func TestSpliceConnectionsRecoversGoroutinePanic(t *testing.T) {
	var panics atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		spliceConnections(eofTestConn{}, panicTestReader{}, eofTestConn{}, func(string) {
			panics.Add(1)
		})
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("spliceConnections hung after a copy goroutine panic")
	}
	assert.Equal(t, int32(1), panics.Load())
}
