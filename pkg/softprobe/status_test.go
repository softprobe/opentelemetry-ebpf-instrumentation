// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuntimeStatusSnapshot(t *testing.T) {
	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	dp := &fakeDataplane{}
	require.NoError(t, bridge.AttachDataplane(dp))

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)

	rt, err := NewRuntime(cfg, WithRuntimeDataplaneBridge(bridge), WithRuntimeCACertPath(""))
	require.NoError(t, err)
	require.NoError(t, rt.Start(t.Context()))
	defer func() { _ = rt.Close() }()

	status := rt.Status()
	assert.True(t, status.Enabled)
	assert.True(t, status.ProxyHealthy)
	assert.False(t, status.FuseOpen)
	assert.NotEmpty(t, status.EgressAddr)
	assert.NotZero(t, status.LastHeartbeat)
	assert.Contains(t, status.Handlers, "http_tls")
	assert.Contains(t, status.Handlers, "mysql")
	assert.Contains(t, status.Handlers, "postgres")
	assert.Contains(t, status.Handlers, "redis")

	rt.recordPanic("test")
	require.Eventually(t, func() bool {
		return rt.Status().PanicCount == 1
	}, time.Second, 10*time.Millisecond)

	rt.markProxyUnhealthy("test-unhealthy")
	status = rt.Status()
	assert.False(t, status.ProxyHealthy)
	assert.Equal(t, uint64(1), status.FailOpenTransitions)
	assert.Equal(t, "test-unhealthy", status.LastUnhealthyReason)
	assert.False(t, status.FailOpenSince.IsZero())
	assert.Equal(t, 0, status.ActiveConnsAtFailOpen)
	require.NotNil(t, status.TLS)
	assert.True(t, status.TLS.CAReady)
	assert.False(t, status.TLS.CAPersistent)
}

func TestRuntimeRecordsUnknownProtocolsRedacted(t *testing.T) {
	rt := &Runtime{
		cfg:              Config{UnknownProtocolPolicy: UnknownProtocolLog},
		log:              slog.Default(),
		unknownProtocols: make(map[string]*UnknownProtocolObservation),
	}
	target := EgressTarget{PID: 42, AddrPort: netip.MustParseAddrPort("10.0.0.5:27017")}
	payload := []byte("AUTH super-secret")
	rt.recordUnknownProtocol(target, payload)
	rt.recordUnknownProtocol(target, payload)

	observations := rt.Status().UnknownProtocols
	require.Len(t, observations, 1)
	obs := observations[0]
	assert.Equal(t, uint32(42), obs.PID)
	assert.Equal(t, "10.0.0.5:27017", obs.Destination)
	assert.Equal(t, uint16(27017), obs.Port)
	assert.Equal(t, uint64(2), obs.Count)
	assert.Len(t, obs.Fingerprint, 8)
	assert.NotContains(t, obs.Fingerprint, "AUTH")
	assert.NotContains(t, obs.Fingerprint, "secret")
	assert.Equal(t, len(payload), obs.PreambleBytes)

	passthrough := &Runtime{
		cfg:              Config{UnknownProtocolPolicy: UnknownProtocolPassthrough},
		log:              slog.Default(),
		unknownProtocols: make(map[string]*UnknownProtocolObservation),
	}
	passthrough.recordUnknownProtocol(target, payload)
	assert.Empty(t, passthrough.Status().UnknownProtocols)
}

func TestRuntimeUnknownProtocolsBounded(t *testing.T) {
	rt := &Runtime{
		cfg:              Config{UnknownProtocolPolicy: UnknownProtocolLog},
		log:              slog.Default(),
		unknownProtocols: make(map[string]*UnknownProtocolObservation),
	}
	for i := range maxUnknownProtocols + 10 {
		rt.recordUnknownProtocol(EgressTarget{
			PID:      uint32(i + 1),
			AddrPort: netip.MustParseAddrPort("10.0.0.1:8080"),
		}, []byte(strings.Repeat("x", 4)))
	}
	assert.Len(t, rt.Status().UnknownProtocols, maxUnknownProtocols)
}

func TestShouldCaptureExchange(t *testing.T) {
	var traceID [16]byte
	copy(traceID[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	var zeroTraceID [16]byte
	assert.False(t, ShouldCaptureExchange(0, traceID))
	assert.True(t, ShouldCaptureExchange(1, traceID))
	assert.False(t, ShouldCaptureExchange(0.5, traceID))
	assert.True(t, ShouldCaptureExchange(0.5, zeroTraceID))
	assert.True(t, ShouldSampleTrace(1, traceID))
	assert.False(t, ShouldSampleTrace(0, traceID))
}

func TestRuntimeStatusNilAndDisabled(t *testing.T) {
	var nilRuntime *Runtime
	assert.Equal(t, Status{}, nilRuntime.Status())

	rt, err := NewRuntime(Config{Enabled: false}, WithRuntimeCACertPath(""))
	require.NoError(t, err)
	require.NoError(t, rt.Start(context.Background()))
	defer func() { _ = rt.Close() }()
	assert.False(t, rt.Status().Enabled)
	assert.False(t, rt.Status().ProxyHealthy)
}
