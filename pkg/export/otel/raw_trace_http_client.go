// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
)

const (
	rawTraceContentType      = "application/x-protobuf"
	rawTraceJSONContentType  = "application/json"
	rawTraceMaxResponseBytes = 4 * 1024 * 1024
)

type rawTraceUploader interface {
	Start(context.Context) error
	Stop(context.Context) error
	UploadRawTraces(context.Context, []byte) error
}

type rawHTTPTraceClient struct {
	endpoint     string
	headers      http.Header
	httpClient   *http.Client
	gzip         bool
	reporter     imetrics.Reporter
	retryInitial time.Duration
	retryMax     time.Duration
	retryTotal   time.Duration
	stopCtx      context.Context
	stop         context.CancelFunc
}

func newRawHTTPTraceClient(cfg otelcfg.TracesConfig, reporter imetrics.Reporter) (*rawHTTPTraceClient, error) {
	opts, err := otelcfg.HTTPTracesEndpointOptions(&cfg)
	if err != nil {
		return nil, err
	}
	path := opts.URLPath
	if path == "" {
		path = "/v1/traces"
	}
	scheme := opts.Scheme
	if scheme == "" {
		if opts.Insecure {
			scheme = "http"
		} else {
			scheme = "https"
		}
	}
	endpoint := url.URL{Scheme: scheme, Host: opts.Endpoint, Path: path}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if opts.UnixSocketAddr != "" {
		transport = otelcfg.UnixTransport(opts.UnixSocketAddr)
	} else {
		tlsCfg, tlsErr := otlpTLSConfig("TRACES", opts.SkipTLSVerify)
		if tlsErr != nil {
			return nil, tlsErr
		}
		if tlsCfg != nil {
			transport.TLSClientConfig = tlsCfg
		}
	}

	initial, maxInterval, maxElapsed := traceRetrySettings(cfg)
	headers := make(http.Header, len(opts.Headers)+2)
	for k, v := range opts.Headers {
		headers.Set(k, v)
	}
	headers.Set("User-Agent", "OTel OTLP Exporter Go/"+otlptrace.Version())
	headers.Set("Content-Type", rawTraceContentType)

	stopCtx, stop := context.WithCancel(context.Background())
	return &rawHTTPTraceClient{
		endpoint:     endpoint.String(),
		headers:      headers,
		httpClient:   &http.Client{Transport: transport, Timeout: defaultTraceRequestTimeout},
		gzip:         cfg.GetCompression() == "gzip",
		reporter:     reporter,
		retryInitial: initial,
		retryMax:     maxInterval,
		retryTotal:   maxElapsed,
		stopCtx:      stopCtx,
		stop:         stop,
	}, nil
}

func (c *rawHTTPTraceClient) Start(context.Context) error {
	return nil
}

func (c *rawHTTPTraceClient) Stop(context.Context) error {
	c.stop()
	return nil
}

func (c *rawHTTPTraceClient) UploadRawTraces(ctx context.Context, data []byte) error {
	body, err := c.encodeBody(data)
	if err != nil {
		return err
	}

	uploadCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.stopCtx, cancel)
	defer func() {
		stop()
		cancel()
	}()

	deadline := time.Now().Add(c.retryTotal)
	interval := c.retryInitial
	for {
		err, retryable, throttle := c.uploadAttempt(uploadCtx, body)
		if err == nil {
			return nil
		}
		var partial *partialSuccessError
		if !errors.As(err, &partial) {
			reportTraceAttempt(uploadCtx, c.reporter, err)
		}
		if !retryable {
			return err
		}
		delay := interval
		if throttle > delay {
			delay = throttle
		}
		if c.retryTotal > 0 && time.Now().Add(delay).After(deadline) {
			return fmt.Errorf("max retry time would elapse: %w", err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-uploadCtx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return uploadCtx.Err()
		case <-timer.C:
		}
		interval *= 2
		if interval > c.retryMax {
			interval = c.retryMax
		}
	}
}

func (c *rawHTTPTraceClient) encodeBody(data []byte) ([]byte, error) {
	if !c.gzip {
		return data, nil
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (c *rawHTTPTraceClient) uploadAttempt(ctx context.Context, body []byte) (error, bool, time.Duration) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err, false, 0
	}
	for k, vals := range c.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if c.gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		retryable := false
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Temporary() {
			retryable = true
		}
		return err, retryable, 0
	}
	defer func() { _ = resp.Body.Close() }()

	limited := io.LimitReader(resp.Body, rawTraceMaxResponseBytes+1)
	respData, readErr := io.ReadAll(limited)
	if readErr != nil {
		return readErr, false, 0
	}
	if int64(len(respData)) > rawTraceMaxResponseBytes {
		return fmt.Errorf("response body too large: exceeded %d bytes", rawTraceMaxResponseBytes), false, 0
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode <= 299 {
		return c.handleSuccessResponse(resp.Header.Get("Content-Type"), respData), false, 0
	}

	respStr := strings.TrimSpace(string(respData))
	if respStr == "" {
		respStr = "(empty)"
	}
	bodyErr := fmt.Errorf("body: %s", respStr)
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		throttle := retryAfterDuration(resp.Header.Get("Retry-After"))
		return fmt.Errorf("retry-able request failure: %w", bodyErr), true, throttle
	default:
		return fmt.Errorf("failed to send to %s: %s (%w)", c.endpoint, resp.Status, bodyErr), false, 0
	}
}

type partialSuccessError struct {
	err error
}

func (e *partialSuccessError) Error() string { return e.err.Error() }
func (e *partialSuccessError) Unwrap() error { return e.err }

func (c *rawHTTPTraceClient) handleSuccessResponse(contentType string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	resp := ptraceotlp.NewExportResponse()
	switch contentType {
	case rawTraceContentType:
		if err := resp.UnmarshalProto(data); err != nil {
			return err
		}
	case rawTraceJSONContentType:
		if err := resp.UnmarshalJSON(data); err != nil {
			return err
		}
	default:
		return nil
	}
	partial := resp.PartialSuccess()
	rejected := partial.RejectedSpans()
	msg := partial.ErrorMessage()
	if rejected == 0 && msg == "" {
		return nil
	}
	if msg == "" {
		msg = "empty message"
	}
	return &partialSuccessError{err: fmt.Errorf("OTLP partial success: %s (%d spans rejected)", msg, rejected)}
}

func retryAfterDuration(v string) time.Duration {
	if v == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(v, 10, 64); err == nil && seconds >= 0 {
		const maxSeconds = int64(1<<63-1) / int64(time.Second)
		if seconds > maxSeconds {
			return time.Duration(1<<63 - 1)
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(v); err == nil {
		return max(time.Until(when), 0)
	}
	return 0
}
