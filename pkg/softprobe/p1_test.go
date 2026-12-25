// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newPanicFuseTestRuntime(t *testing.T, cfg PanicFuseConfig) (*Runtime, *fakeDataplane) {
	t.Helper()
	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	dp := &fakeDataplane{}
	require.NoError(t, bridge.AttachDataplane(dp))
	rt := &Runtime{
		cfg: Config{
			Enabled:   true,
			PanicFuse: cfg,
		},
		bridge:              bridge,
		log:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		activeConns:         make(map[net.Conn]struct{}),
		stopped:             make(chan struct{}),
		proxyHealthy:        true,
		panicTimes:          nil,
		failOpenTransitions: 0,
	}
	return rt, dp
}

func TestPanicFuseCooldownZeroStaysLatched(t *testing.T) {
	rt, dp := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Threshold:   2,
		Window:      time.Second,
		Cooldown:    0,
		ProbeWindow: time.Second,
	})
	rt.recordPanic("test")
	rt.recordPanic("test")

	status := rt.Status()
	assert.True(t, status.FuseOpen)
	assert.Equal(t, "open", status.FuseState)
	assert.False(t, status.ProxyHealthy)
	assert.True(t, status.FuseCooldownUntil.IsZero())
	reports := dp.healthReports()
	require.NotEmpty(t, reports)
	assert.False(t, reports[len(reports)-1])

	rt.tickPanicFuse(time.Now().Add(24 * time.Hour))
	status = rt.Status()
	assert.True(t, status.FuseOpen)
	assert.Equal(t, "open", status.FuseState)
	assert.False(t, status.ProxyHealthy)
}

func TestPanicFuseHalfOpenRecovery(t *testing.T) {
	rt, dp := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Threshold:   2,
		Window:      time.Second,
		Cooldown:    100 * time.Millisecond,
		ProbeWindow: 200 * time.Millisecond,
	})
	rt.recordPanic("test")
	rt.recordPanic("test")

	status := rt.Status()
	require.True(t, status.FuseOpen)
	require.Equal(t, "open", status.FuseState)
	require.False(t, status.FuseCooldownUntil.IsZero())
	assert.WithinDuration(t, time.Now().Add(100*time.Millisecond), status.FuseCooldownUntil, 50*time.Millisecond)

	rt.tickPanicFuse(status.FuseCooldownUntil.Add(-time.Millisecond))
	assert.Equal(t, "open", rt.Status().FuseState)

	rt.tickPanicFuse(status.FuseCooldownUntil)
	status = rt.Status()
	assert.False(t, status.FuseOpen)
	assert.Equal(t, "half_open", status.FuseState)
	assert.True(t, status.ProxyHealthy)
	reports := dp.healthReports()
	require.NotEmpty(t, reports)
	assert.True(t, reports[len(reports)-1])
	require.False(t, status.FuseOpenedAt.IsZero())

	rt.tickPanicFuse(rt.Status().FuseOpenedAt.Add(500 * time.Millisecond))
	status = rt.Status()
	assert.Equal(t, "closed", status.FuseState)
	assert.False(t, status.FuseOpen)
	assert.True(t, status.ProxyHealthy)
	assert.Equal(t, uint64(1), status.FuseRecoveries)
	assert.Zero(t, status.FuseReopenCount)
	assert.True(t, status.FuseOpenedAt.IsZero())
	assert.True(t, status.FailOpenSince.IsZero())
}

func TestPanicFuseHalfOpenPanicReopensWithBackoff(t *testing.T) {
	rt, dp := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Threshold:   2,
		Window:      time.Second,
		Cooldown:    100 * time.Millisecond,
		ProbeWindow: 200 * time.Millisecond,
	})
	rt.recordPanic("test")
	rt.recordPanic("test")
	status := rt.Status()
	require.Equal(t, uint64(1), status.FailOpenTransitions)

	rt.tickPanicFuse(status.FuseCooldownUntil)
	require.Equal(t, "half_open", rt.Status().FuseState)

	rt.recordPanic("test")
	status = rt.Status()
	assert.True(t, status.FuseOpen)
	assert.Equal(t, "open", status.FuseState)
	assert.False(t, status.ProxyHealthy)
	assert.Equal(t, uint64(1), status.FuseReopenCount)
	assert.Equal(t, uint64(2), status.FailOpenTransitions)
	assert.WithinDuration(t, time.Now().Add(200*time.Millisecond), status.FuseCooldownUntil, 100*time.Millisecond)
	reports := dp.healthReports()
	assert.False(t, reports[len(reports)-1])

	rt.tickPanicFuse(status.FuseCooldownUntil)
	require.Equal(t, "half_open", rt.Status().FuseState)
	rt.tickPanicFuse(time.Now().Add(time.Second))
	status = rt.Status()
	assert.Equal(t, "closed", status.FuseState)
	assert.Equal(t, uint64(1), status.FuseRecoveries)
	assert.Zero(t, status.FuseReopenCount)
}

func TestPanicFuseDoesNotRecoverPermanentUnhealthy(t *testing.T) {
	rt, _ := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Threshold:   2,
		Window:      time.Second,
		Cooldown:    50 * time.Millisecond,
		ProbeWindow: 50 * time.Millisecond,
	})
	rt.recordPanic("test")
	rt.recordPanic("test")
	rt.markProxyUnhealthy("egress listener closed")
	require.True(t, rt.permanentUnhealthy)

	rt.tickPanicFuse(time.Now().Add(time.Hour))
	status := rt.Status()
	assert.Equal(t, "open", status.FuseState)
	assert.True(t, status.FuseOpen)
	assert.False(t, status.ProxyHealthy)

	other, _ := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Cooldown:    50 * time.Millisecond,
		ProbeWindow: 50 * time.Millisecond,
	})
	other.markProxyUnhealthy("ingress listener failed")
	other.tickPanicFuse(time.Now().Add(time.Hour))
	assert.False(t, other.Status().ProxyHealthy)
	assert.Equal(t, "closed", other.Status().FuseState)
}

func TestPanicFuseConcurrentTransitions(t *testing.T) {
	rt, _ := newPanicFuseTestRuntime(t, PanicFuseConfig{
		Threshold:   2,
		Window:      time.Second,
		Cooldown:    10 * time.Millisecond,
		ProbeWindow: 10 * time.Millisecond,
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				rt.recordPanic("concurrent")
				rt.tickPanicFuse(time.Now().Add(time.Duration(i) * 20 * time.Millisecond))
				_ = rt.Status()
			}
		}()
	}
	wg.Wait()
	status := rt.Status()
	assert.Contains(t, []string{"closed", "open", "half_open"}, status.FuseState)
}
