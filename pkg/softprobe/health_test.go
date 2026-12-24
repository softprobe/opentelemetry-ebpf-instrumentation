// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDataplaneBridgePropagatesProxyHealth(t *testing.T) {
	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	dp := &fakeDataplane{}

	require.NoError(t, bridge.ReportProxyHealth(true))
	require.NoError(t, bridge.AttachDataplane(dp))
	assert.Equal(t, []bool{true}, dp.healthReports())

	require.NoError(t, bridge.ReportProxyHealth(false))
	assert.Equal(t, []bool{true, false}, dp.healthReports())
}

func TestDataplaneBridgeUnregistersIngressListener(t *testing.T) {
	ctx := context.Background()
	ln, err := ListenNonMPTCP(ctx, "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	dp := &fakeDataplane{}
	require.NoError(t, bridge.AttachDataplane(dp))
	require.NoError(t, bridge.SetIngressListener(ln))
	assert.Same(t, ln, dp.registered())

	require.NoError(t, bridge.SetIngressListener(nil))
	assert.Nil(t, dp.registered())
	assert.Equal(t, 1, dp.unregisterCount())
}

func TestRuntimeProxyHealthHeartbeatLifecycle(t *testing.T) {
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, rt.Start(ctx))

	require.Eventually(t, func() bool {
		reports := dp.healthReports()
		return len(reports) > 1 && reports[len(reports)-1]
	}, 2*time.Second, 10*time.Millisecond)

	beforeHeartbeat := len(dp.healthReports())
	require.Eventually(t, func() bool {
		return len(dp.healthReports()) > beforeHeartbeat
	}, time.Second, 10*time.Millisecond, "health loop must refresh heartbeat")

	require.NoError(t, rt.Close())
	reportsAfterClose := dp.healthReports()
	require.NotEmpty(t, reportsAfterClose)
	assert.False(t, reportsAfterClose[len(reportsAfterClose)-1])

	time.Sleep(defaultProxyHealthInterval + 100*time.Millisecond)
	assert.Equal(t, len(reportsAfterClose), len(dp.healthReports()), "closed runtime must not report healthy again")
}

func TestRuntimeMarksUnhealthyWhenEgressListenerCloses(t *testing.T) {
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, rt.Start(ctx))
	defer func() { _ = rt.Close() }()

	require.Eventually(t, func() bool {
		reports := dp.healthReports()
		return len(reports) > 0 && reports[len(reports)-1]
	}, 2*time.Second, 10*time.Millisecond)

	rt.mu.Lock()
	lns := append([]net.Listener(nil), rt.egressLns...)
	rt.mu.Unlock()
	require.NotEmpty(t, lns)
	require.NoError(t, lns[0].Close())

	require.Eventually(t, func() bool {
		reports := dp.healthReports()
		return len(reports) > 0 && !reports[len(reports)-1]
	}, 2*time.Second, 10*time.Millisecond)

	time.Sleep(defaultProxyHealthInterval + 100*time.Millisecond)
	reports := dp.healthReports()
	assert.False(t, reports[len(reports)-1], "unhealthy runtime must not report healthy again")
}

func TestIngressListenerNotifiesFailureOnAcceptError(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1

	failed := make(chan error, 1)
	l := NewIngressListener(cfg, NewReplayRegistry(16, time.Minute), nil, NewDataplaneBridge(nil))
	l.onFailure = func(err error) {
		select {
		case failed <- err:
		default:
		}
	}
	require.NoError(t, l.Start(context.Background()))
	defer func() { _ = l.Close() }()

	l.mu.Lock()
	ln := l.ln
	l.mu.Unlock()
	require.NoError(t, ln.Close())

	select {
	case err := <-failed:
		assert.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("expected ingress listener failure notification")
	}
}

func TestIngressListenerFailureIsNotReportedDuringClose(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1

	l := NewIngressListener(cfg, NewReplayRegistry(16, time.Minute), nil, NewDataplaneBridge(nil))
	failed := make(chan error, 1)
	l.onFailure = func(err error) {
		if !errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case failed <- err:
		default:
		}
	}
	require.NoError(t, l.Start(context.Background()))
	require.NoError(t, l.Close())

	select {
	case err := <-failed:
		t.Fatalf("unexpected failure notification during graceful close: %v", err)
	case <-time.After(defaultProxyHealthInterval):
	}
}
