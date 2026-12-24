// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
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

type capturingResponseBody struct {
	io.ReadCloser
	capture *boundedCapture
	cancel  context.CancelFunc
}

func (b *capturingResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		_, _ = b.capture.Write(p[:n])
	}
	return n, err
}

func (b *capturingResponseBody) Close() error {
	err := b.ReadCloser.Close()
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
	return err
}

func (h *HTTPProtocolHandler) hasActiveReplaySessions() bool {
	return h.replayRegistry != nil && h.replayRegistry.Len() > 0
}

func (h *HTTPProtocolHandler) forwardLiveRequestStreaming(
	ctx context.Context,
	req *http.Request,
	origDst netip.AddrPort,
	isTLS bool,
	sni string,
) (*http.Response, *boundedCapture, *boundedCapture, error) {
	reqCapture := newBoundedCapture(h.cfg.MaxBodyBytes)
	var (
		body          io.Reader
		contentLength int64
	)
	if req.Body != nil && req.Body != http.NoBody {
		body = io.TeeReader(req.Body, reqCapture)
		contentLength = req.ContentLength
	}
	resp, respCapture, err := h.streamLiveForward(ctx, req, body, contentLength, origDst, isTLS, sni)
	if err != nil {
		return nil, reqCapture, nil, err
	}
	return resp, reqCapture, respCapture, nil
}

func (h *HTTPProtocolHandler) forwardLiveBufferedStreamingResponse(
	ctx context.Context,
	req *http.Request,
	rawReqBody []byte,
	origDst netip.AddrPort,
	isTLS bool,
	sni string,
) (*http.Response, *boundedCapture, error) {
	resp, respCapture, err := h.streamLiveForward(
		ctx, req, bytes.NewReader(rawReqBody), int64(len(rawReqBody)), origDst, isTLS, sni)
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
) (*http.Response, *boundedCapture, error) {
	if !origDst.IsValid() {
		return nil, nil, errors.New("missing original destination for outbound HTTP call")
	}
	h.stats.LiveForwards.Add(1)

	fullURL, targetAuthority, serverName, err := liveForwardURL(req, origDst, isTLS, sni)
	if err != nil {
		return nil, nil, err
	}

	fwdCtx, cancel := context.WithTimeout(ctx, defaultUpstreamTimeout)
	outReq, err := http.NewRequestWithContext(fwdCtx, req.Method, fullURL, nil)
	if err != nil {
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
		cancel()
		return nil, nil, err
	}

	respCapture := newBoundedCapture(h.cfg.MaxBodyBytes)
	if resp.Body != nil {
		resp.Body = &capturingResponseBody{ReadCloser: resp.Body, capture: respCapture, cancel: cancel}
	} else {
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
