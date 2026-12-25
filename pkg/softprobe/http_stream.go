// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type boundedCapture struct {
	mu        sync.Mutex
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func newBoundedCapture(limit int) *boundedCapture {
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	return &boundedCapture{limit: limit}
}

func (c *boundedCapture) Write(p []byte) (int, error) {
	if c == nil || len(p) == 0 {
		return len(p), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	remaining := c.limit - c.buf.Len()
	if remaining > 0 {
		n := min(len(p), remaining)
		_, _ = c.buf.Write(p[:n])
		if n < len(p) {
			c.truncated = true
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

func (c *boundedCapture) Bytes() []byte {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() == 0 {
		return nil
	}
	return bytes.Clone(c.buf.Bytes())
}

func (c *boundedCapture) Truncated() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}

type streamActivity struct {
	last atomic.Int64
}

func newStreamActivity() *streamActivity {
	a := &streamActivity{}
	a.touch()
	return a
}

func (a *streamActivity) touch() {
	if a != nil {
		a.last.Store(time.Now().UnixNano())
	}
}

func (a *streamActivity) idleFor(now time.Time) time.Duration {
	if a == nil {
		return 0
	}
	return now.Sub(time.Unix(0, a.last.Load()))
}

type streamWatchdog struct {
	done chan struct{}
	once sync.Once
}

func startStreamWatchdog(cancel context.CancelFunc, activity *streamActivity, timeout time.Duration) *streamWatchdog {
	w := &streamWatchdog{}
	if timeout <= 0 {
		return w
	}
	w.done = make(chan struct{})
	go func() {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case <-w.done:
				return
			case now := <-timer.C:
				idle := activity.idleFor(now)
				if idle >= timeout {
					cancel()
					return
				}
				timer.Reset(timeout - idle)
			}
		}
	}()
	return w
}

func (w *streamWatchdog) stop() {
	if w == nil || w.done == nil {
		return
	}
	w.once.Do(func() { close(w.done) })
}

type requestBodyTracker struct {
	rc            io.ReadCloser
	contentLength int64
	read          atomic.Int64
	eof           atomic.Bool
	onProgress    func()
}

func newRequestBodyTracker(rc io.ReadCloser, contentLength int64, onProgress func()) *requestBodyTracker {
	return &requestBodyTracker{
		rc:            rc,
		contentLength: contentLength,
		onProgress:    onProgress,
	}
}

func (t *requestBodyTracker) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.read.Add(int64(n))
		if t.onProgress != nil {
			t.onProgress()
		}
	}
	if errors.Is(err, io.EOF) {
		t.eof.Store(true)
	}
	return n, err
}

func (t *requestBodyTracker) Close() error {
	return t.rc.Close()
}

func (t *requestBodyTracker) Complete() bool {
	if t == nil {
		return true
	}
	if t.contentLength >= 0 {
		return t.read.Load() >= t.contentLength
	}
	return t.eof.Load()
}

type capturingResponseBody struct {
	io.ReadCloser
	capture  *boundedCapture
	cancel   context.CancelFunc
	watchdog *streamWatchdog
	activity *streamActivity
	closeMu  sync.Mutex
}

func (b *capturingResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		_, _ = b.capture.Write(p[:n])
		b.activity.touch()
	}
	return n, err
}

func (b *capturingResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.closeMu.Lock()
	cancel := b.cancel
	b.cancel = nil
	watchdog := b.watchdog
	b.watchdog = nil
	b.closeMu.Unlock()
	if watchdog != nil {
		watchdog.stop()
	}
	if cancel != nil {
		cancel()
	}
	return err
}

type activityWriteConn struct {
	net.Conn
	activity *streamActivity
	timeout  time.Duration
}

func (c *activityWriteConn) Write(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.activity.touch()
	}
	return n, err
}

type headerFlushingWriter struct {
	bw        *bufio.Writer
	out       io.Writer
	buffering bool
}

func (w *headerFlushingWriter) Write(p []byte) (int, error) {
	if w.buffering {
		return w.bw.Write(p)
	}
	return w.out.Write(p)
}

func (w *headerFlushingWriter) flushHeaders() error {
	if !w.buffering {
		return nil
	}
	w.buffering = false
	return w.bw.Flush()
}

type flushHeaderBody struct {
	io.ReadCloser
	start func() error
	once  sync.Once
	err   error
}

func (b *flushHeaderBody) Read(p []byte) (int, error) {
	b.once.Do(func() { b.err = b.start() })
	if b.err != nil {
		return 0, b.err
	}
	return b.ReadCloser.Read(p)
}

func writeHTTP1Response(rwConn net.Conn, resp *http.Response, activity *streamActivity, idleTimeout time.Duration) error {
	var out io.Writer = rwConn
	if activity != nil {
		out = &activityWriteConn{
			Conn:     rwConn,
			activity: activity,
			timeout:  idleTimeout,
		}
		defer func() { _ = rwConn.SetWriteDeadline(time.Time{}) }()
	}
	bw := acquireProxyWriter(out)
	defer releaseProxyWriter(bw)
	hw := &headerFlushingWriter{bw: bw, out: out, buffering: true}
	if resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = &flushHeaderBody{ReadCloser: resp.Body, start: hw.flushHeaders}
	}
	err := resp.Write(hw)
	if err == nil {
		err = hw.flushHeaders()
	}
	return err
}

type streamedForward struct {
	resp        *http.Response
	reqCapture  *boundedCapture
	respCapture *boundedCapture
	activity    *streamActivity
	bodyTracker *requestBodyTracker
}

func (s *streamedForward) requestBodyComplete() bool {
	return s == nil || s.bodyTracker == nil || s.bodyTracker.Complete()
}

func (h *HTTPProtocolHandler) hasActiveReplaySessions() bool {
	return h.replayRegistry != nil && h.replayRegistry.HasEntries()
}

func (h *HTTPProtocolHandler) forwardLiveRequestStreaming(
	ctx context.Context,
	req *http.Request,
	origDst netip.AddrPort,
	isTLS bool,
	sni string,
) (*streamedForward, error) {
	reqCapture := newBoundedCapture(h.cfg.MaxBodyBytes)
	activity := newStreamActivity()
	var (
		body          io.Reader
		contentLength int64
		tracker       *requestBodyTracker
	)
	if req.Body != nil && req.Body != http.NoBody {
		contentLength = req.ContentLength
		tracker = newRequestBodyTracker(req.Body, req.ContentLength, activity.touch)
		body = io.TeeReader(tracker, reqCapture)
	}
	resp, respCapture, err := h.streamLiveForward(ctx, req, body, contentLength, origDst, isTLS, sni, activity)
	if err != nil {
		return nil, err
	}
	return &streamedForward{
		resp:        resp,
		reqCapture:  reqCapture,
		respCapture: respCapture,
		activity:    activity,
		bodyTracker: tracker,
	}, nil
}

func (h *HTTPProtocolHandler) forwardLiveBufferedStreamingResponse(
	ctx context.Context,
	req *http.Request,
	rawReqBody []byte,
	origDst netip.AddrPort,
	isTLS bool,
	sni string,
) (*http.Response, *boundedCapture, error) {
	activity := newStreamActivity()
	resp, respCapture, err := h.streamLiveForward(
		ctx, req, bytes.NewReader(rawReqBody), int64(len(rawReqBody)), origDst, isTLS, sni, activity)
	if err != nil {
		return nil, respCapture, err
	}
	return resp, respCapture, nil
}

func (h *HTTPProtocolHandler) streamLiveForward(
	ctx context.Context,
	req *http.Request,
	body io.Reader,
	contentLength int64,
	origDst netip.AddrPort,
	isTLS bool,
	sni string,
	activity *streamActivity,
) (*http.Response, *boundedCapture, error) {
	if !origDst.IsValid() {
		return nil, nil, errors.New("missing original destination for outbound HTTP call")
	}
	h.stats.LiveForwards.Add(1)

	fullURL, targetAuthority, serverName, err := liveForwardURL(req, origDst, isTLS, sni)
	if err != nil {
		return nil, nil, err
	}

	fwdCtx, cancel := context.WithCancel(ctx)
	watchdog := startStreamWatchdog(cancel, activity, h.cfg.HTTPStreamIdleTimeout)
	outReq, err := http.NewRequestWithContext(fwdCtx, req.Method, fullURL, nil)
	if err != nil {
		watchdog.stop()
		cancel()
		return nil, nil, err
	}
	outReq.Host = targetAuthority
	copyForwardHeaders(outReq.Header, req.Header)
	if body != nil {
		outReq.Body = io.NopCloser(body)
		outReq.ContentLength = contentLength
	} else {
		outReq.Body = nil
		outReq.ContentLength = 0
	}

	tr := h.transportFor(origDst, isTLS, serverName)
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if isTLS {
			h.noteUpstreamTLSFailure(origDst, serverName, err)
		}
		watchdog.stop()
		cancel()
		return nil, nil, err
	}

	respCapture := newBoundedCapture(h.cfg.MaxBodyBytes)
	if resp.Body != nil {
		resp.Body = &capturingResponseBody{
			ReadCloser: resp.Body,
			capture:    respCapture,
			cancel:     cancel,
			watchdog:   watchdog,
			activity:   activity,
		}
	} else {
		watchdog.stop()
		cancel()
	}
	return resp, respCapture, nil
}

func (h *HTTPProtocolHandler) recordStreamedLiveExchange(
	ctx context.Context,
	req *http.Request,
	oc OutgoingConnectionContext,
	rawStart, rawEnd uint64,
	rawReqBody []byte,
	resp *http.Response,
	rawRespBody []byte,
) {
	traceID, _, hasTrace := h.resolveOutboundTrace(ctx, req.Header, 0, 0, 0)
	if !hasTrace {
		if resolvedID, ok := h.resolvePostForwardTrace(ctx, oc.SockCookie, rawStart, rawEnd); ok {
			traceID = resolvedID
			hasTrace = true
		}
	}
	if !hasTrace {
		return
	}
	h.recordLiveExchange(traceID, req, rawReqBody, resp, rawRespBody)
}
