// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"log/slog"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigRecordRateAndExcludedPortsValidation(t *testing.T) {
	base := DefaultConfig()
	base.Enabled = true
	base.AppID = "travel-ota"

	for _, rate := range []float64{-0.1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		cfg := base
		cfg.RecordRate = rate
		require.ErrorContains(t, cfg.Validate(), "record_rate")
	}
	clampedRate := base
	clampedRate.RecordRate = 1.5
	require.NoError(t, clampedRate.Validate())
	assert.Equal(t, 1.0, clampedRate.WithDefaults().RecordRate)
	zeroRate := base
	zeroRate.RecordRate = 0
	require.NoError(t, zeroRate.Validate())

	for _, mode := range []string{"warn", "strict"} {
		cfg := base
		cfg.PreflightMode = mode
		require.NoError(t, cfg.Validate())
	}
	badMode := base
	badMode.PreflightMode = "off"
	require.ErrorContains(t, badMode.Validate(), "preflight_mode")

	defaults := DefaultConfig()
	assert.Equal(t, PreflightModeWarn, defaults.PreflightMode)
	assert.Equal(t, DefaultPanicFuseConfig(), defaults.PanicFuse)
	for _, fuse := range []PanicFuseConfig{
		{Threshold: -1, Window: time.Second, ProbeWindow: time.Second},
		{Threshold: 1, Window: -time.Second, ProbeWindow: time.Second},
		{Threshold: 1, Window: time.Second, Cooldown: -time.Second, ProbeWindow: time.Second},
		{Threshold: 1, Window: time.Second, ProbeWindow: -time.Second},
	} {
		cfg := base
		cfg.PanicFuse = fuse
		require.ErrorContains(t, cfg.Validate(), "panic_fuse")
	}

	for _, ports := range [][]int{{0}, {65536}, {-1}} {
		cfg := base
		cfg.ExcludedPorts = ports
		require.ErrorContains(t, cfg.Validate(), "excluded_ports")
	}

	tooMany := make([]int, MaxExcludedPorts+1)
	for i := range tooMany {
		tooMany[i] = i + 1
	}
	cfg := base
	cfg.ExcludedPorts = tooMany
	require.ErrorContains(t, cfg.Validate(), "excluded_ports")

	dupes := base
	dupes.ExcludedPorts = []int{9000, 9000, 9001}
	require.NoError(t, dupes.Validate())
	assert.Equal(t, []int{9000, 9000, 9001}, dupes.WithDefaults().ExcludedPorts)

	empty := base
	empty.ExcludedPorts = []int{}
	assert.Nil(t, empty.WithDefaults().ExcludedPorts)
}

func TestExporterDropCounters(t *testing.T) {
	logBefore := logRecordsDroppedTotal.Load()
	logExp := &LogExporter{
		ch:  make(chan LogRecordInput, 1),
		log: slog.Default(),
	}
	rec := LogRecordInput{TraceID: [16]byte{1}, Body: "line"}
	assert.True(t, logExp.Enqueue(rec))
	assert.False(t, logExp.Enqueue(rec))
	assert.Equal(t, uint64(1), logExp.Dropped())
	assert.Equal(t, logBefore+1, logRecordsDroppedTotal.Load())

	mockerBefore := mockersDroppedTotal.Load()
	fileExp := &FileExporter{
		ch:  make(chan *SpMocker, 1),
		log: slog.Default(),
	}
	mocker := &SpMocker{TraceID: "trace-1"}
	assert.True(t, fileExp.Enqueue(mocker))
	assert.False(t, fileExp.Enqueue(mocker))
	assert.Equal(t, uint64(1), fileExp.Dropped())
	assert.Equal(t, mockerBefore+1, mockersDroppedTotal.Load())
}

func TestExchangeCacheEvictionAndOverflowCounters(t *testing.T) {
	cache := NewHTTPExchangeCache(1, time.Minute)
	trace1 := [16]byte{1}
	trace2 := [16]byte{2}
	cache.RecordHTTPClient(trace1, "GET", "/a", CapturedHTTPClientExchange{})
	cache.RecordHTTPClient(trace2, "GET", "/b", CapturedHTTPClientExchange{})
	assert.GreaterOrEqual(t, cache.Evictions(), uint64(1))

	for range maxCapturedExchangesPerRoute + 2 {
		cache.RecordDatabase(trace2, CapturedDatabaseExchange{SQL: "SELECT 1"})
	}
	assert.GreaterOrEqual(t, cache.RouteOverflows(), uint64(1))
}
