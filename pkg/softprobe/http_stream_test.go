// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBoundedCaptureTruncates(t *testing.T) {
	capture := newBoundedCapture(5)
	n, err := capture.Write([]byte("abc"))
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	n, err = capture.Write([]byte("defgh"))
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "abcde", string(capture.Bytes()))
	assert.True(t, capture.Truncated())
}

func newHTTPStreamingRuntime(
	t *testing.T,
	upstreamAddr string,
	maxBodyBytes int,
	recordRate float64,
	bridge *DataplaneBridge,
) *Runtime {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)
	cfg.MaxBodyBytes = maxBodyBytes
	cfg.RecordRate = recordRate

	targetAddr := netip.MustParseAddrPort(upstreamAddr)
	rt, err := NewRuntime(
		cfg,
		WithRuntimeCACertPath(""),
		WithRuntimeReplayRegistry(NewReplayRegistry(16, time.Minute)),
		WithRuntimeDataplaneBridge(bridge),
		WithRuntimeEgressTargetResolver(func(_ net.Addr) (EgressTarget, bool) {
			return EgressTarget{SockCookie: 99, AddrPort: targetAddr, PID: 7}, true
		}),
	)
	require.NoError(t, err)
	require.NoError(t, rt.Start(t.Context()))
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func TestHTTPStreamingLargeBodiesAreBoundedCapture(t *testing.T) {
	const (
		maxCapture = 1024
		largeSize  = 2 * 1024 * 1024
	)
	largeReqBody := bytes.Repeat([]byte("a"), largeSize)
	largeRespBody := bytes.Repeat([]byte("b"), largeSize)
	var upstreamReqLen atomic.Int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upstreamReqLen.Store(int64(len(body)))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(largeRespBody)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(largeRespBody)
	}))
	defer upstream.Close()

	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	rt := newHTTPStreamingRuntime(t, strings.TrimPrefix(upstream.URL, "http://"), maxCapture, 1.0, bridge)

	const traceHex = "11223344556677889900aabbccddeeff"
	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	header := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\n"+
		"traceparent: 00-%s-0102030405060708-01\r\n\r\n", len(largeReqBody), traceHex)
	_, err = io.WriteString(conn, header)
	require.NoError(t, err)
	_, err = conn.Write(largeReqBody)
	require.NoError(t, err)

	req := &http.Request{Method: http.MethodPost}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, largeSize, len(respBody))
	assert.Equal(t, largeSize, int(upstreamReqLen.Load()))

	require.Eventually(t, func() bool {
		ex, ok := bridge.ExchangeCache().ConsumeHTTPClient(mustParseTraceID(t, traceHex), http.MethodPost, "/upload")
		if !ok {
			return false
		}
		assert.Len(t, ex.RequestBody, maxCapture)
		assert.Len(t, ex.ResponseBody, maxCapture)
		return true
	}, 2*time.Second, 10*time.Millisecond)
}

func TestHTTPStreamingChunkedResponse(t *testing.T) {
	chunks := []string{"hello ", "streaming ", "world"}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flusher, _ := w.(http.Flusher)
		for _, chunk := range chunks {
			_, _ = io.WriteString(w, chunk)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer upstream.Close()

	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	rt := newHTTPStreamingRuntime(t, strings.TrimPrefix(upstream.URL, "http://"), 16, 1.0, bridge)

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_, err = io.WriteString(conn, "GET /stream HTTP/1.1\r\nHost: example\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, strings.Join(chunks, ""), string(body))
}

func TestHTTPStreamingSkipsCaptureForUnsampledTrace(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	bridge := NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))
	rt := newHTTPStreamingRuntime(t, strings.TrimPrefix(upstream.URL, "http://"), 64, 0.5, bridge)

	send := func(traceHex string) {
		conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
		require.NoError(t, err)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		req := fmt.Sprintf("GET /trace HTTP/1.1\r\nHost: example\r\n"+
			"traceparent: 00-%s-0102030405060708-01\r\n\r\n", traceHex)
		_, err = io.WriteString(conn, req)
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	const unsampledTrace = "ffffffffffffffffffffffffffffffff"
	const sampledTrace = "00000000000000000000000000000001"
	send(unsampledTrace)
	send(sampledTrace)

	require.Eventually(t, func() bool {
		_, ok := bridge.ExchangeCache().ConsumeHTTPClient(mustParseTraceID(t, sampledTrace), http.MethodGet, "/trace")
		return ok
	}, 2*time.Second, 10*time.Millisecond)
	_, ok := bridge.ExchangeCache().ConsumeHTTPClient(mustParseTraceID(t, unsampledTrace), http.MethodGet, "/trace")
	assert.False(t, ok, "unsampled trace must not populate exchange cache")
	_ = rt
}

func mustParseTraceID(t *testing.T, hex string) [16]byte {
	t.Helper()
	id, err := ParseTraceIDHex(hex)
	require.NoError(t, err)
	return id
}
