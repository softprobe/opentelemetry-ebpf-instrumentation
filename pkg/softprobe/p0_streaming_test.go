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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newStreamingRuntimeWithConfig(
	t *testing.T,
	upstreamAddr string,
	mutate func(*Config),
) *Runtime {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AppID = "travel-ota"
	cfg.IngressProxyPort = -1
	cfg.EgressProxyPort = reserveFreePort(t)
	cfg.MaxBodyBytes = 1024
	if mutate != nil {
		mutate(&cfg)
	}
	targetAddr := netip.MustParseAddrPort(upstreamAddr)
	rt, err := NewRuntime(
		cfg,
		WithRuntimeCACertPath(""),
		WithRuntimeReplayRegistry(NewReplayRegistry(16, time.Minute)),
		WithRuntimeDataplaneBridge(NewDataplaneBridge(NewWriteContextTracker(16, time.Minute))),
		WithRuntimeEgressTargetResolver(func(_ net.Addr) (EgressTarget, bool) {
			return EgressTarget{SockCookie: 77, AddrPort: targetAddr, PID: 9}, true
		}),
	)
	require.NoError(t, err)
	require.NoError(t, rt.Start(t.Context()))
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func TestHTTPStreamingSlowClientIsNotBoundToHeaderTimeout(t *testing.T) {
	bodySize := 8 * 1024 * 1024
	responseBody := bytes.Repeat([]byte("c"), bodySize)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(responseBody)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(responseBody)
	}))
	defer upstream.Close()

	previousHeaderTimeout := upstreamResponseHeaderTimeout
	upstreamResponseHeaderTimeout = 150 * time.Millisecond
	t.Cleanup(func() { upstreamResponseHeaderTimeout = previousHeaderTimeout })

	rt := newStreamingRuntimeWithConfig(t, strings.TrimPrefix(upstream.URL, "http://"), func(cfg *Config) {
		cfg.HTTPStreamIdleTimeout = 100 * time.Millisecond
	})

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	_, err = io.WriteString(conn, "GET /large HTTP/1.1\r\nHost: example\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReaderSize(conn, 32*1024)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	start := time.Now()
	var total int
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			total += n
			time.Sleep(2 * time.Millisecond)
		}
		if readErr == io.EOF {
			break
		}
		require.NoError(t, readErr)
	}
	assert.Equal(t, bodySize, total)
	assert.Greater(t, time.Since(start), 2*upstreamResponseHeaderTimeout,
		"slow but progressing client must outlive the upstream header timeout")
}

func TestHTTPStreamingIdleTimeoutDisconnectsStalledUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		time.Sleep(800 * time.Millisecond)
		_, _ = w.Write([]byte("0123456789"))
	}))
	defer upstream.Close()

	rt := newStreamingRuntimeWithConfig(t, strings.TrimPrefix(upstream.URL, "http://"), func(cfg *Config) {
		cfg.HTTPStreamIdleTimeout = 80 * time.Millisecond
	})

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_, err = io.WriteString(conn, "GET /stall HTTP/1.1\r\nHost: example\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	defer resp.Body.Close()

	start := time.Now()
	_, readErr := io.ReadAll(resp.Body)
	require.Error(t, readErr)
	assert.Less(t, time.Since(start), 600*time.Millisecond)
}

func TestHTTPStreamingEarlyUpstreamResponseClosesKeepAlive(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/early" {
			w.Header().Set("Content-Length", "9")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(w, "too large")
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	rt := newStreamingRuntimeWithConfig(t, strings.TrimPrefix(upstream.URL, "http://"), nil)

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	_, err = io.WriteString(conn,
		"POST /early HTTP/1.1\r\nHost: example\r\nContent-Length: 1000000\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	require.NoError(t, err)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	assert.True(t, resp.Close, "incomplete request body must force Connection: close")
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "too large", string(body))

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = reader.ReadByte()
	require.Error(t, err, "connection must not accept another request after an incomplete upload")

	// A fresh connection still works.
	second, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer second.Close()
	_ = second.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(second, "GET /ok HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	okResp, err := http.ReadResponse(bufio.NewReader(second), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	okBody, err := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, okResp.StatusCode)
	assert.Equal(t, "ok", string(okBody))
}

func TestHTTPStreamingEarlyUpstreamResponseChunkedRequest(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, readErr := br.ReadString('\n')
			if readErr != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied")
		_, _ = io.Copy(io.Discard, br)
	}()

	rt := newStreamingRuntimeWithConfig(t, ln.Addr().String(), nil)

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	_, err = io.WriteString(conn,
		"POST /early HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.True(t, resp.Close)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "denied", string(body))

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = reader.ReadByte()
	require.Error(t, err)
}

func TestHTTPStreamingCompleteRequestKeepsKeepAlive(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, r.URL.Path+":"+string(body))
	}))
	defer upstream.Close()

	rt := newStreamingRuntimeWithConfig(t, strings.TrimPrefix(upstream.URL, "http://"), nil)

	conn, err := net.DialTimeout("tcp4", rt.EgressAddr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	_, err = io.WriteString(conn,
		"POST /one HTTP/1.1\r\nHost: example\r\nContent-Length: 5\r\n\r\nhello"+
			"GET /two HTTP/1.1\r\nHost: example\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	first, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	require.NoError(t, err)
	firstBody, err := io.ReadAll(first.Body)
	_ = first.Body.Close()
	require.NoError(t, err)
	assert.False(t, first.Close)
	assert.Equal(t, "/one:hello", string(firstBody))

	second, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	secondBody, err := io.ReadAll(second.Body)
	_ = second.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "/two:", string(secondBody))
}

func TestActivityWriteConnEnforcesWriteDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	writer := &activityWriteConn{Conn: client, activity: newStreamActivity(), timeout: 50 * time.Millisecond}
	start := time.Now()
	_, err := writer.Write([]byte("blocked"))
	require.Error(t, err)
	assert.Less(t, time.Since(start), time.Second)
}

func TestRequestBodyTrackerComplete(t *testing.T) {
	body := io.NopCloser(strings.NewReader("hello"))
	known := newRequestBodyTracker(body, 5, nil)
	buf := make([]byte, 5)
	_, err := io.ReadFull(known, buf)
	require.NoError(t, err)
	assert.True(t, known.Complete(), "known content-length is complete once all bytes were read")

	chunked := newRequestBodyTracker(io.NopCloser(strings.NewReader("hello")), -1, nil)
	_, err = io.ReadFull(chunked, buf)
	require.NoError(t, err)
	assert.False(t, chunked.Complete(), "chunked body is incomplete until EOF")
	_, err = io.ReadAll(chunked)
	require.NoError(t, err)
	assert.True(t, chunked.Complete())
}
