// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestLogExporterForwardsCorrelatedOTLPLogsAndReplayID(t *testing.T) {
	var (
		mu       sync.Mutex
		received []plog.Logs
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v1/logs", r.URL.Path)
		assert.Equal(t, "application/x-protobuf", r.Header.Get("Content-Type"))
		body, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var unmarshaler plog.ProtoUnmarshaler
		ld, err := unmarshaler.UnmarshalLogs(body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, ld)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg := NewReplayRegistry(64, time.Minute)
	replayTraceID := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	recordTraceID := [16]byte{0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	spanID := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	reg.RegisterInbound(InboundReplayMetadata{
		Mode:            ModeReplay,
		RecordedTraceID: "orig-trace-1",
		ReplayID:        "replay-42",
		HasTraceContext: true,
		TraceContext: TraceContext{
			Version: 0x00,
			TraceID: replayTraceID,
			SpanID:  spanID,
			Flags:   0x01,
		},
	})

	exp := NewLogExporter(Config{
		Enabled:       true,
		AppID:         "travel-ota",
		VectorLogsURL: srv.URL + "/v1/logs",
	}, reg, WithLogFlushInterval(20*time.Millisecond))
	require.NotNil(t, exp)

	assert.False(t, exp.Enqueue(LogRecordInput{
		TraceID: [16]byte{},
		SpanID:  spanID,
		Body:    "uncorrelated startup line\n",
	}))
	assert.True(t, exp.Enqueue(LogRecordInput{
		Timestamp: time.Unix(1730000500, 0),
		TraceID:   recordTraceID,
		SpanID:    spanID,
		Body:      "2026-11-13 INFO Searching NDC flights DXB->LHR\n",
	}))
	assert.True(t, exp.Enqueue(LogRecordInput{
		Timestamp: time.Unix(1730000501, 0),
		TraceID:   replayTraceID,
		SpanID:    spanID,
		Body:      "2026-11-13 WARN Replay fallback triggered\r\n",
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, exp.Close(ctx))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, received)

	var records []plog.LogRecord
	for _, ld := range received {
		for i := 0; i < ld.ResourceLogs().Len(); i++ {
			rl := ld.ResourceLogs().At(i)
			svcName, ok := rl.Resource().Attributes().Get("service.name")
			require.True(t, ok)
			assert.Equal(t, "travel-ota", svcName.Str())
			for j := 0; j < rl.ScopeLogs().Len(); j++ {
				sl := rl.ScopeLogs().At(j)
				for k := 0; k < sl.LogRecords().Len(); k++ {
					records = append(records, sl.LogRecords().At(k))
				}
			}
		}
	}
	require.Len(t, records, 2)

	rec0 := records[0]
	assert.Equal(t, "2026-11-13 INFO Searching NDC flights DXB->LHR", rec0.Body().Str())
	assert.Equal(t, "INFO", rec0.SeverityText())
	assert.Equal(t, FormatTraceIDHex(recordTraceID), rec0.TraceID().String())
	assert.Equal(t, FormatSpanIDHex(spanID), rec0.SpanID().String())
	src0, ok := rec0.Attributes().Get("sp.source")
	require.True(t, ok)
	assert.Equal(t, "app", src0.Str())
	_, hasReplay0 := rec0.Attributes().Get("sp.replay_id")
	assert.False(t, hasReplay0)

	rec1 := records[1]
	assert.Equal(t, "2026-11-13 WARN Replay fallback triggered", rec1.Body().Str())
	assert.Equal(t, "WARN", rec1.SeverityText())
	rep1, ok := rec1.Attributes().Get("sp.replay_id")
	require.True(t, ok)
	assert.Equal(t, "replay-42", rep1.Str())
}

func TestNewLogExporterDisabledOrEmptyURLReturnsNil(t *testing.T) {
	assert.Nil(t, NewLogExporter(Config{Enabled: false, VectorLogsURL: "http://vector:4318/v1/logs"}, nil))
	assert.Nil(t, NewLogExporter(Config{Enabled: true, VectorLogsURL: ""}, nil))
}

func TestLogExporterAgentSourceExplicitReplayIDAndSpanEnricherEmission(t *testing.T) {
	var (
		mu       sync.Mutex
		received []plog.Logs
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var unmarshaler plog.ProtoUnmarshaler
		ld, err := unmarshaler.UnmarshalLogs(body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, ld)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg := NewReplayRegistry(64, time.Minute)
	traceID := [16]byte{0xa1, 0xb2, 0xc3, 0xd4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	spanID := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	childSpanID := [8]byte{0x11, 0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81}

	cfg := Config{
		Enabled:       true,
		AppID:         "travel-ota",
		Env:           "pro",
		RecordRate:    1.0,
		VectorLogsURL: srv.URL + "/v1/logs",
	}

	exp := NewLogExporter(cfg, reg, WithLogFlushInterval(20*time.Millisecond))
	require.NotNil(t, exp)
	assert.True(t, exp.Enqueue(LogRecordInput{
		TraceID:      traceID,
		SpanID:       spanID,
		Source:       LogSourceAgent,
		ReplayID:     "explicit-replay-99",
		SeverityText: "INFO",
		Body:         "softprobe replayed Servlet POST /api/flights/search status=200",
	}))

	enricher := NewSpanEnricher(Config{
		Enabled:    true,
		AppID:      "travel-ota",
		Env:        "pro",
		RecordRate: 1.0,
	}, reg)
	enricher.SetLogExporter(exp)

	nowNano := time.Now().UnixNano()
	servletSpan := &request.Span{
		Type:    request.EventTypeHTTP,
		Method:  "POST",
		Path:    "/api/flights/search",
		Status:  200,
		TraceID: trace.TraceID(traceID),
		SpanID:  trace.SpanID(spanID),
	}
	resServlet := enricher.EnrichSpan(servletSpan, traceID, spanID, nowNano, nowNano+2_000_000)
	require.NotNil(t, resServlet.Mocker)

	clientSpan := &request.Span{
		Type:         request.EventTypeHTTPClient,
		Method:       "POST",
		Path:         "/ndc/v21.3/airshopping",
		Status:       200,
		TraceID:      trace.TraceID(traceID),
		SpanID:       trace.SpanID(childSpanID),
		ParentSpanID: trace.SpanID(spanID),
	}
	resClient := enricher.EnrichSpan(clientSpan, traceID, childSpanID, nowNano, nowNano+3_000_000)
	require.NotNil(t, resClient.Mocker)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, enricher.Close(ctx))

	mu.Lock()
	defer mu.Unlock()
	var records []plog.LogRecord
	for _, ld := range received {
		for i := 0; i < ld.ResourceLogs().Len(); i++ {
			rl := ld.ResourceLogs().At(i)
			for j := 0; j < rl.ScopeLogs().Len(); j++ {
				sl := rl.ScopeLogs().At(j)
				for k := 0; k < sl.LogRecords().Len(); k++ {
					records = append(records, sl.LogRecords().At(k))
				}
			}
		}
	}
	require.Len(t, records, 3)

	src0, ok := records[0].Attributes().Get("sp.source")
	require.True(t, ok)
	assert.Equal(t, LogSourceAgent, src0.Str())
	rep0, ok := records[0].Attributes().Get("sp.replay_id")
	require.True(t, ok)
	assert.Equal(t, "explicit-replay-99", rep0.Str())
	assert.Equal(t, FormatTraceIDHex(traceID), records[0].TraceID().String())

	src1, ok := records[1].Attributes().Get("sp.source")
	require.True(t, ok)
	assert.Equal(t, LogSourceAgent, src1.Str())
	_, hasReplay1 := records[1].Attributes().Get("sp.replay_id")
	assert.False(t, hasReplay1)
	assert.Equal(t, "softprobe recorded Servlet /api/flights/search", records[1].Body().Str())

	src2, ok := records[2].Attributes().Get("sp.source")
	require.True(t, ok)
	assert.Equal(t, LogSourceAgent, src2.Str())
	assert.Equal(t, "softprobe recorded HttpClient /ndc/v21.3/airshopping", records[2].Body().Str())
}

func TestLogExporterDrainReportsRemainingWhenBackendSlow(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(release)

	reg := NewReplayRegistry(16, time.Minute)
	exp := NewLogExporter(Config{
		Enabled:       true,
		AppID:         "travel-ota",
		VectorLogsURL: srv.URL + "/v1/logs",
	}, reg, WithLogFlushInterval(time.Hour))
	require.NotNil(t, exp)

	for i := range 2 {
		assert.True(t, exp.Enqueue(LogRecordInput{
			TraceID:      [16]byte{byte(i + 1), 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			SpanID:       [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
			SeverityText: "INFO",
			Body:         "slow backend log line",
		}))
	}

	drainCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-started:
			cancel()
		case <-time.After(2 * time.Second):
		}
	}()

	remaining, err := exp.Drain(drainCtx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 2, remaining)
	assert.False(t, exp.Enqueue(LogRecordInput{
		TraceID: [16]byte{9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		Body:    "late log",
	}))
}

func TestLogExporterSendsAuthorizationHeaderForIngestionKey(t *testing.T) {
	authHeaderCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case authHeaderCh <- r.Header.Get("Authorization"):
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg := NewReplayRegistry(16, time.Minute)
	traceID := [16]byte{0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	spanID := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}

	exp := NewLogExporter(Config{
		Enabled:       true,
		AppID:         "travel-ota",
		VectorLogsURL: srv.URL + "/v1/logs",
		IngestionKey:  "spk_log_secret_123",
	}, reg, WithLogFlushInterval(20*time.Millisecond))
	require.NotNil(t, exp)

	assert.True(t, exp.Enqueue(LogRecordInput{
		TraceID:      traceID,
		SpanID:       spanID,
		Source:       LogSourceAgent,
		SeverityText: "INFO",
		Body:         "authenticated log line",
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, exp.Close(ctx))

	select {
	case auth := <-authHeaderCh:
		assert.Equal(t, "Bearer spk_log_secret_123", auth)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for log exporter request")
	}
}
