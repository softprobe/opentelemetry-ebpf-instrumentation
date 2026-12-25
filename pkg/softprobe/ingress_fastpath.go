// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const (
	fastIngressMaxHeaderBytes = defaultProxyBufSize
	fastIngressMaxChunkLine   = 8192
)

// ingressFastPathEnabled is an internal switch used by tests and rollback; it is
// not exposed as user configuration.
var ingressFastPathEnabled = true

var (
	errFastHeaderTooLarge = errors.New("ingress fast path: header too large")
	errFastHeaderInvalid  = errors.New("ingress fast path: invalid header")
	errFastBodyShort      = errors.New("ingress fast path: unexpected end of body")
)

type ingressFastPathResult struct {
	handled  bool
	fallback *bufio.Reader
}

type fastHeader struct {
	name  []byte
	value []byte
}

type fastRequestHeader struct {
	raw             []byte
	method          []byte
	http10          bool
	contentLength   int64
	hasContentLen   bool
	chunked         bool
	closeAfter      bool
	upgrade         bool
	expectContinue  bool
	replayCandidate bool
}

type fastResponseHeader struct {
	raw           []byte
	statusCode    int
	http10        bool
	contentLength int64
	hasContentLen bool
	chunked       bool
	closeAfter    bool
}

func (l *IngressListener) handleIngressFastPath(
	ctx context.Context,
	inConn net.Conn,
	inWriter *bufio.Writer,
	reqReader *bufio.Reader,
	targetAddr string,
) ingressFastPathResult {
	var (
		appConn   net.Conn
		appBuf    *bufio.Reader
		appWriter *bufio.Writer
	)
	closeApp := func() {
		if appWriter != nil {
			_ = appWriter.Flush()
			releaseProxyWriter(appWriter)
			appWriter = nil
		}
		if appBuf != nil {
			releaseProxyReader(appBuf)
			appBuf = nil
		}
		if appConn != nil {
			_ = appConn.Close()
			appConn = nil
		}
	}
	defer closeApp()

	ensureApp := func() error {
		if appConn != nil {
			return nil
		}
		dialed, dialErr := l.dialContext(ctx, "tcp4", targetAddr)
		if dialErr != nil {
			return dialErr
		}
		appConn = dialed
		appBuf = acquireProxyReader(appConn, 0)
		appWriter = acquireProxyWriter(appConn)
		return nil
	}

	makeFallback := func(header []byte) ingressFastPathResult {
		closeApp()
		prefixed := io.MultiReader(bytes.NewReader(bytes.Clone(header)), reqReader)
		return ingressFastPathResult{fallback: acquireProxyReader(prefixed, 0)}
	}

	copyBuf := acquireCopyBuffer()
	defer releaseCopyBuffer(copyBuf)
	headerBuf := make([]byte, 0, 4096)
	respHeaderBuf := make([]byte, 0, 4096)

	for {
		headerBuf, err := readFastHeaderBlock(reqReader, headerBuf, fastIngressMaxHeaderBytes)
		if err != nil {
			if errors.Is(err, errFastHeaderTooLarge) {
				return makeFallback(headerBuf)
			}
			return ingressFastPathResult{handled: true}
		}
		reqHdr, headers, err := parseFastRequestHeader(headerBuf)
		if err != nil {
			if errors.Is(err, errFastHeaderInvalid) {
				return makeFallback(headerBuf)
			}
			return ingressFastPathResult{handled: true}
		}
		// Replay/upgrade/expect and unsupported framing must use the full
		// net/http path so existing replay and edge-case semantics are preserved.
		if reqHdr.replayCandidate || reqHdr.upgrade || reqHdr.expectContinue || hasUnsupportedRequestFraming(reqHdr, headers) {
			return makeFallback(headerBuf)
		}

		if err := ensureApp(); err != nil {
			return makeFallback(headerBuf)
		}
		if _, err := appWriter.Write(reqHdr.raw); err != nil {
			return ingressFastPathResult{handled: true}
		}
		if err := appWriter.Flush(); err != nil {
			return ingressFastPathResult{handled: true}
		}

		if reqHdr.chunked {
			if err := copyFastChunked(reqReader, appWriter, copyBuf); err != nil {
				return ingressFastPathResult{handled: true}
			}
			if err := appWriter.Flush(); err != nil {
				return ingressFastPathResult{handled: true}
			}
		} else if reqHdr.hasContentLen && reqHdr.contentLength > 0 {
			if err := copyFastFixed(reqReader, appWriter, reqHdr.contentLength, copyBuf); err != nil {
				return ingressFastPathResult{handled: true}
			}
			if err := appWriter.Flush(); err != nil {
				return ingressFastPathResult{handled: true}
			}
		}

		respDone := false
		for !respDone {
			var readErr error
			respHeaderBuf, readErr = readFastHeaderBlock(appBuf, respHeaderBuf[:0], fastIngressMaxHeaderBytes)
			if readErr != nil {
				return ingressFastPathResult{handled: true}
			}
			respHdr, _, parseErr := parseFastResponseHeader(respHeaderBuf)
			if parseErr != nil {
				return ingressFastPathResult{handled: true}
			}
			if _, err := inWriter.Write(respHdr.raw); err != nil {
				return ingressFastPathResult{handled: true}
			}
			if err := inWriter.Flush(); err != nil {
				return ingressFastPathResult{handled: true}
			}

			informational := respHdr.statusCode >= 100 && respHdr.statusCode <= 199
			if informational {
				if respHdr.statusCode == http.StatusSwitchingProtocols {
					return ingressFastPathResult{handled: true}
				}
				continue
			}
			respDone = true

			noBody := bytes.Equal(reqHdr.method, []byte(http.MethodHead)) ||
				respHdr.statusCode == http.StatusNoContent || respHdr.statusCode == http.StatusNotModified

			closeDelimited := false
			switch {
			case noBody:
			case respHdr.chunked:
				if err := copyFastChunked(appBuf, inWriter, copyBuf); err != nil {
					return ingressFastPathResult{handled: true}
				}
			case respHdr.hasContentLen:
				if respHdr.contentLength > 0 {
					if err := copyFastFixed(appBuf, inWriter, respHdr.contentLength, copyBuf); err != nil {
						return ingressFastPathResult{handled: true}
					}
				}
			default:
				closeDelimited = true
				if _, err := io.CopyBuffer(inWriter, appBuf, copyBuf); err != nil {
					return ingressFastPathResult{handled: true}
				}
			}
			if err := inWriter.Flush(); err != nil {
				return ingressFastPathResult{handled: true}
			}
			if reqHdr.closeAfter || respHdr.closeAfter || closeDelimited {
				return ingressFastPathResult{handled: true}
			}
		}
	}
}

func readFastHeaderBlock(r *bufio.Reader, buf []byte, maxBytes int) ([]byte, error) {
	buf = buf[:0]
	for {
		line, err := r.ReadSlice('\n')
		buf = append(buf, line...)
		if len(buf) > maxBytes {
			return buf, errFastHeaderTooLarge
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return buf, errFastHeaderTooLarge
			}
			return buf, err
		}
		if len(line) == 1 && line[0] == '\n' {
			return buf, nil
		}
		if len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			return buf, nil
		}
	}
}

func splitFastHeaderLines(raw []byte) [][]byte {
	lines := make([][]byte, 0, 8)
	for len(raw) > 0 {
		idx := bytes.IndexByte(raw, '\n')
		if idx < 0 {
			lines = append(lines, bytes.TrimSuffix(raw, []byte("\r")))
			break
		}
		line := raw[:idx]
		raw = raw[idx+1:]
		line = bytes.TrimSuffix(line, []byte("\r"))
		lines = append(lines, line)
	}
	return lines
}

func parseFastRequestHeader(raw []byte) (fastRequestHeader, []fastHeader, error) {
	var out fastRequestHeader
	out.raw = raw
	lines := splitFastHeaderLines(raw)
	if len(lines) == 0 {
		return out, nil, errFastHeaderInvalid
	}
	parts := bytes.Fields(lines[0])
	if len(parts) != 3 {
		return out, nil, errFastHeaderInvalid
	}
	out.method = parts[0]
	switch string(parts[2]) {
	case "HTTP/1.0":
		out.http10 = true
	case "HTTP/1.1":
	default:
		return out, nil, errFastHeaderInvalid
	}

	headers, connClose, connKeepAlive, err := parseFastHeaders(lines[1:])
	if err != nil {
		return out, nil, err
	}
	out.closeAfter = connClose || (out.http10 && !connKeepAlive)
	for _, h := range headers {
		name := h.name
		switch {
		case bytes.EqualFold(name, []byte(HeaderTracestate)) || hasSPHeaderPrefix(name):
			out.replayCandidate = true
		case bytes.EqualFold(name, []byte("upgrade")):
			if len(bytes.TrimSpace(h.value)) > 0 {
				out.upgrade = true
			}
		case bytes.EqualFold(name, []byte("expect")):
			if len(bytes.TrimSpace(h.value)) > 0 {
				out.expectContinue = true
			}
		case bytes.EqualFold(name, []byte("content-length")):
			n, parseErr := parseFastContentLength(h.value)
			if parseErr != nil {
				return out, nil, errFastHeaderInvalid
			}
			if out.hasContentLen && out.contentLength != n {
				return out, nil, errFastHeaderInvalid
			}
			out.hasContentLen = true
			out.contentLength = n
		case bytes.EqualFold(name, []byte("transfer-encoding")):
			te := strings.ToLower(string(bytes.TrimSpace(h.value)))
			if te != "chunked" {
				return out, nil, errFastHeaderInvalid
			}
			out.chunked = true
		case bytes.EqualFold(name, []byte("connection")):
			if hasFastHeaderToken(h.value, "upgrade") {
				out.upgrade = true
			}
		}
	}
	return out, headers, nil
}

func parseFastResponseHeader(raw []byte) (fastResponseHeader, []fastHeader, error) {
	var out fastResponseHeader
	out.raw = raw
	lines := splitFastHeaderLines(raw)
	if len(lines) == 0 {
		return out, nil, errFastHeaderInvalid
	}
	parts := bytes.Fields(lines[0])
	if len(parts) < 2 {
		return out, nil, errFastHeaderInvalid
	}
	switch string(parts[0]) {
	case "HTTP/1.0":
		out.http10 = true
	case "HTTP/1.1":
	default:
		return out, nil, errFastHeaderInvalid
	}
	code, err := strconv.Atoi(string(parts[1]))
	if err != nil || code < 100 || code > 999 {
		return out, nil, errFastHeaderInvalid
	}
	out.statusCode = code
	headers, connClose, connKeepAlive, err := parseFastHeaders(lines[1:])
	if err != nil {
		return out, nil, err
	}
	out.closeAfter = connClose || (out.http10 && !connKeepAlive)
	for _, h := range headers {
		switch {
		case bytes.EqualFold(h.name, []byte("content-length")):
			n, parseErr := parseFastContentLength(h.value)
			if parseErr != nil {
				return out, nil, errFastHeaderInvalid
			}
			if out.hasContentLen && out.contentLength != n {
				return out, nil, errFastHeaderInvalid
			}
			out.hasContentLen = true
			out.contentLength = n
		case bytes.EqualFold(h.name, []byte("transfer-encoding")):
			te := strings.ToLower(string(bytes.TrimSpace(h.value)))
			if te != "chunked" {
				return out, nil, errFastHeaderInvalid
			}
			out.chunked = true
		}
	}
	return out, headers, nil
}

func parseFastHeaders(lines [][]byte) ([]fastHeader, bool, bool, error) {
	headers := make([]fastHeader, 0, len(lines))
	var connClose, connKeepAlive bool
	for _, line := range lines {
		if len(line) == 0 {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil, false, false, errFastHeaderInvalid
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return nil, false, false, errFastHeaderInvalid
		}
		name := bytes.TrimSpace(line[:colon])
		value := bytes.TrimSpace(line[colon+1:])
		headers = append(headers, fastHeader{name: name, value: value})
		if bytes.EqualFold(name, []byte("connection")) {
			if hasFastHeaderToken(value, "close") {
				connClose = true
			}
			if hasFastHeaderToken(value, "keep-alive") {
				connKeepAlive = true
			}
		}
	}
	return headers, connClose, connKeepAlive, nil
}

func hasSPHeaderPrefix(name []byte) bool {
	return len(name) >= 3 && (name[0] == 's' || name[0] == 'S') &&
		(name[1] == 'p' || name[1] == 'P') && name[2] == '-'
}

func hasFastHeaderToken(value []byte, token string) bool {
	for part := range bytes.SplitSeq(value, []byte(",")) {
		if strings.EqualFold(string(bytes.TrimSpace(part)), token) {
			return true
		}
	}
	return false
}

func parseFastContentLength(value []byte) (int64, error) {
	trimmed := string(bytes.TrimSpace(value))
	if trimmed == "" {
		return 0, errFastHeaderInvalid
	}
	n, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || n < 0 {
		return 0, errFastHeaderInvalid
	}
	return n, nil
}

func hasUnsupportedRequestFraming(hdr fastRequestHeader, _ []fastHeader) bool {
	return hdr.chunked && hdr.hasContentLen
}

func copyFastFixed(src io.Reader, dst io.Writer, n int64, buf []byte) error {
	if n <= 0 {
		return nil
	}
	written, err := io.CopyBuffer(dst, io.LimitReader(src, n), buf)
	if err != nil {
		return err
	}
	if written != n {
		return errFastBodyShort
	}
	return nil
}

func copyFastChunked(src *bufio.Reader, dst io.Writer, buf []byte) error {
	for {
		line, err := src.ReadSlice('\n')
		if err != nil {
			return err
		}
		if len(line) > fastIngressMaxChunkLine {
			return errFastHeaderInvalid
		}
		if _, err := dst.Write(line); err != nil {
			return err
		}
		sizeText := strings.TrimSpace(string(line))
		if idx := strings.IndexByte(sizeText, ';'); idx >= 0 {
			sizeText = strings.TrimSpace(sizeText[:idx])
		}
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil || size < 0 {
			return errFastHeaderInvalid
		}
		if size == 0 {
			for {
				trailer, readErr := src.ReadSlice('\n')
				if readErr != nil {
					return readErr
				}
				if _, writeErr := dst.Write(trailer); writeErr != nil {
					return writeErr
				}
				if len(trailer) == 1 && trailer[0] == '\n' {
					return nil
				}
				if len(trailer) == 2 && trailer[0] == '\r' && trailer[1] == '\n' {
					return nil
				}
			}
		}
		if err := copyFastFixed(src, dst, size, buf); err != nil {
			return err
		}
		var crlf [2]byte
		if _, err := io.ReadFull(src, crlf[:]); err != nil {
			return err
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return fmt.Errorf("ingress fast path: invalid chunk terminator")
		}
		if _, err := dst.Write(crlf[:]); err != nil {
			return err
		}
	}
}
