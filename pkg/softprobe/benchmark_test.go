// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func benchmarkTraceID() [16]byte {
	return [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01}
}

func BenchmarkSpanEnricherHTTPServlet(b *testing.B) {
	enricher := NewSpanEnricher(Config{
		Enabled:      true,
		AppID:        "travel-ota",
		RecordRate:   1.0,
		MaxBodyBytes: DefaultMaxBodyBytes,
	}, NewReplayRegistry(128, time.Minute))
	traceID := benchmarkTraceID()
	spanID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	body := bytes.Repeat([]byte("a"), 4096)
	span := &request.Span{
		Type:    request.EventTypeHTTP,
		Method:  http.MethodPost,
		Path:    "/api/orders",
		Status:  http.StatusOK,
		TraceID: trace.TraceID(traceID),
		SpanID:  trace.SpanID(spanID),
		Softprobe: &request.SoftprobeCapture{
			RequestBody:  body,
			ResponseBody: body,
			RequestHeaders: map[string][]string{
				"Content-Type": {"application/json"},
			},
			ResponseHeaders: map[string][]string{
				"Content-Type": {"application/json"},
			},
		},
	}
	now := time.Now().UnixNano()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = enricher.EnrichSpan(span, traceID, spanID, now, now+1_000_000)
	}
}

func BenchmarkSpanEnricherMySQL(b *testing.B) {
	enricher := NewSpanEnricher(Config{
		Enabled:    true,
		AppID:      "travel-ota",
		RecordRate: 1.0,
	}, NewReplayRegistry(128, time.Minute))
	traceID := benchmarkTraceID()
	spanID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	span := &request.Span{
		Type:        request.EventTypeSQLClient,
		SubType:     int(request.DBMySQL),
		DBNamespace: "demo",
		Statement:   "SELECT name FROM users WHERE id = ?",
		TraceID:     trace.TraceID(traceID),
		SpanID:      trace.SpanID(spanID),
	}
	now := time.Now().UnixNano()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = enricher.EnrichSpan(span, traceID, spanID, now, now+1_000_000)
	}
}

func BenchmarkDecodeHTTPBodyGzip(b *testing.B) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write(bytes.Repeat([]byte("payload"), 1024))
	_ = zw.Close()
	raw := compressed.Bytes()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = decodeHTTPBody(raw, "gzip", DefaultMaxBodyBytes)
	}
}

func BenchmarkBoundedCapture(b *testing.B) {
	capture := newBoundedCapture(DefaultMaxBodyBytes)
	chunk := bytes.Repeat([]byte("x"), 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = capture.Write(chunk)
	}
}

func BenchmarkWriteContextTrackerLookup(b *testing.B) {
	tracker := NewWriteContextTracker(32768, time.Minute)
	const cookie = uint64(123)
	offset := uint64(0)
	for range 100 {
		tracker.RecordWrite(SocketWriteContext{
			SockCookie: cookie,
			ByteOffset: offset,
			PayloadLen: 64,
			TraceID:    benchmarkTraceID(),
		})
		offset += 64
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = tracker.LookupInRange(cookie, 0, offset)
	}
}
