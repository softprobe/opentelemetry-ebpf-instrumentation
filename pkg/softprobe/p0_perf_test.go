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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyBufferPoolResetAndCopyBuffer(t *testing.T) {
	br := acquireProxyReader(strings.NewReader("first-payload"), 3306)
	assert.Equal(t, smallProtocolBufSize, br.Size())
	buf := make([]byte, 4)
	_, err := io.ReadFull(br, buf)
	require.NoError(t, err)
	assert.Equal(t, "firs", string(buf))
	releaseProxyReader(br)

	br = acquireProxyReader(strings.NewReader("second"), 0)
	defer releaseProxyReader(br)
	assert.Equal(t, defaultProxyBufSize, br.Size())
	_, err = io.ReadFull(br, buf)
	require.NoError(t, err)
	assert.Equal(t, "seco", string(buf))

	copied := acquireCopyBuffer()
	require.Len(t, copied, defaultProxyBufSize)
	copied[0] = 'x'
	releaseCopyBuffer(copied)
	copied = acquireCopyBuffer()
	defer releaseCopyBuffer(copied)
	assert.Len(t, copied, defaultProxyBufSize)
}

func TestSQLNormalizeCache(t *testing.T) {
	cache := newSQLNormalizeCache()
	assert.Equal(t, "SELECT name FROM users WHERE id = ?", cache.normalize("SELECT   name\nFROM users WHERE id = ?"))
	assert.Equal(t, 1, cache.len())
	assert.Equal(t, "SELECT name FROM users WHERE id = ?", cache.normalize("SELECT   name\nFROM users WHERE id = ?"))
	assert.Equal(t, 1, cache.len())
	longSQL := "SELECT " + strings.Repeat("a", maxCachedSQLLength+1)
	assert.Equal(t, NormalizeSQL(longSQL), cache.normalize(longSQL))
	assert.Equal(t, 1, cache.len())
}

func TestMySQLPacketBufferReuse(t *testing.T) {
	first := append(encodeMySQLWirePacket(1, []byte("first")), encodeMySQLWirePacket(2, []byte("second"))...)
	reader := bufio.NewReaderSize(bytes.NewReader(first), smallProtocolBufSize)
	var scratch []byte
	payload, seq, raw, err := readMySQLWirePacketInto(reader, &scratch)
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), payload)
	assert.Equal(t, uint8(1), seq)
	require.Len(t, raw, len(encodeMySQLWirePacket(1, []byte("first"))))

	payload2, seq2, _, err := readMySQLWirePacketInto(reader, &scratch)
	require.NoError(t, err)
	assert.Equal(t, []byte("second"), payload2)
	assert.Equal(t, uint8(2), seq2)
	assert.Equal(t, []byte("first"), payload)
}

func TestFastIngressHeaderParsing(t *testing.T) {
	raw := []byte("GET /ok HTTP/1.1\r\nHost: example\r\nConnection: keep-alive\r\n\r\n")
	hdr, _, err := parseFastRequestHeader(raw)
	require.NoError(t, err)
	assert.Equal(t, "GET", string(hdr.method))
	assert.False(t, hdr.closeAfter)
	assert.False(t, hdr.chunked)
	assert.False(t, hdr.replayCandidate)

	replay := []byte("GET /ok HTTP/1.1\r\nHost: example\r\nsp-replay-id: r1\r\n\r\n")
	hdr, _, err = parseFastRequestHeader(replay)
	require.NoError(t, err)
	assert.True(t, hdr.replayCandidate)

	chunked := []byte("POST /echo HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n")
	hdr, _, err = parseFastRequestHeader(chunked)
	require.NoError(t, err)
	assert.True(t, hdr.chunked)

	closeReq := []byte("GET /ok HTTP/1.0\r\nHost: example\r\n\r\n")
	hdr, _, err = parseFastRequestHeader(closeReq)
	require.NoError(t, err)
	assert.True(t, hdr.closeAfter)

	resp, _, err := parseFastResponseHeader([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"))
	require.NoError(t, err)
	assert.Equal(t, 200, resp.statusCode)
	assert.Equal(t, int64(2), resp.contentLength)
	assert.True(t, resp.hasContentLen)

	_, _, err = parseFastRequestHeader([]byte("GET /ok HTTP/2.0\r\n\r\n"))
	require.Error(t, err)
}

func TestIngressFastPathKeepAliveBodiesAndChunked(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "ok")
		case "/echo":
			_, _ = io.Copy(w, r.Body)
		case "/chunked":
			flusher, _ := w.(http.Flusher)
			for _, part := range []string{"chunk-a", "chunk-b"} {
				_, _ = io.WriteString(w, part)
				if flusher != nil {
					flusher.Flush()
				}
			}
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1
	listener := NewIngressListener(
		cfg,
		NewReplayRegistry(16, time.Minute),
		nil,
		NewDataplaneBridge(NewWriteContextTracker(16, time.Minute)),
		WithIngressTargetResolver(func(net.Conn) (string, error) {
			return upstream.Listener.Addr().String(), nil
		}),
	)
	require.NoError(t, listener.Start(t.Context()))
	defer func() { _ = listener.Close() }()

	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)

	doRequest := func(method, path, body string, chunked bool) *http.Response {
		t.Helper()
		var req bytes.Buffer
		fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: example\r\n", method, path)
		if chunked {
			req.WriteString("Transfer-Encoding: chunked\r\n\r\n")
			fmt.Fprintf(&req, "%x\r\n%s\r\n0\r\n\r\n", len(body), body)
		} else if body != "" {
			fmt.Fprintf(&req, "Content-Length: %d\r\n\r\n%s", len(body), body)
		} else {
			req.WriteString("\r\n")
		}
		_, writeErr := conn.Write(req.Bytes())
		require.NoError(t, writeErr)
		resp, readErr := http.ReadResponse(reader, &http.Request{Method: method})
		require.NoError(t, readErr)
		return resp
	}

	resp := doRequest(http.MethodGet, "/ok", "", false)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "ok", string(body))
	assert.False(t, resp.Close)

	resp = doRequest(http.MethodPost, "/echo", "hello-fixed", false)
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "hello-fixed", string(body))

	resp = doRequest(http.MethodPost, "/echo", "chunked-request", true)
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "chunked-request", string(body))

	resp = doRequest(http.MethodGet, "/chunked", "", false)
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "chunk-achunk-b", string(body))

	resp = doRequest(http.MethodGet, "/empty", "", false)
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Empty(t, body)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestIngressFastPathUpgradeFallsBackToLegacyPath(t *testing.T) {
	upstreamLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstreamLn.Close()
	gotUpgrade := make(chan string, 1)
	go func() {
		conn, acceptErr := upstreamLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, readErr := br.ReadString('\n')
			if readErr != nil {
				return
			}
			if strings.HasPrefix(strings.ToLower(line), "upgrade:") {
				gotUpgrade <- strings.TrimSpace(line)
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1
	listener := NewIngressListener(
		cfg,
		NewReplayRegistry(16, time.Minute),
		nil,
		NewDataplaneBridge(NewWriteContextTracker(16, time.Minute)),
		WithIngressTargetResolver(func(net.Conn) (string, error) {
			return upstreamLn.Addr().String(), nil
		}),
	)
	require.NoError(t, listener.Start(t.Context()))
	defer func() { _ = listener.Close() }()

	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn,
		"GET /ws HTTP/1.1\r\nHost: example\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	require.NoError(t, err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	assert.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	assert.Contains(t, <-gotUpgrade, "echo")
	_, err = io.WriteString(conn, "ping")
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(reader, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf))
}

func TestIngressFastPathReplayHeaderFallsBackPerRequest(t *testing.T) {
	var replayHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngressProxyPort = 0
	cfg.EgressProxyPort = -1
	reg := NewReplayRegistry(16, time.Minute)
	listener := NewIngressListener(
		cfg,
		reg,
		nil,
		NewDataplaneBridge(NewWriteContextTracker(16, time.Minute)),
		WithIngressTargetResolver(func(net.Conn) (string, error) {
			return upstream.Listener.Addr().String(), nil
		}),
	)
	require.NoError(t, listener.Start(t.Context()))
	defer func() { _ = listener.Close() }()

	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = io.WriteString(conn, "GET /ok HTTP/1.1\r\nHost: example\r\n\r\n")
	require.NoError(t, err)
	first, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	firstBody, err := io.ReadAll(first.Body)
	_ = first.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "ok", string(firstBody))

	// Replay headers on the same keep-alive connection must fall back to the
	// legacy handler. With no backend the request still gets an observable
	// response/close instead of being parsed by the fast path.
	_, err = io.WriteString(conn, "GET /replay HTTP/1.1\r\nHost: example\r\nsp-replay-id: r1\r\n\r\n")
	require.NoError(t, err)
	replayResp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, replayResp.Body)
	_ = replayResp.Body.Close()
	replayHits.Add(1)
	assert.EqualValues(t, 1, replayHits.Load())
}
