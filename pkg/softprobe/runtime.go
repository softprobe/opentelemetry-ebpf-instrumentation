// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultHeartbeatInterval   = 30 * time.Second
	defaultHeartbeatTimeout    = 5 * time.Second
	defaultEgressPeekTimeout   = time.Second
	defaultTLSPeekTimeout      = 5 * time.Second
	defaultProxyHealthInterval = 500 * time.Millisecond
	maxPanicFuseCooldown       = time.Hour
	maxUnknownProtocols        = 64
)

type panicFuseState string

const (
	panicFuseClosed   panicFuseState = "closed"
	panicFuseOpen     panicFuseState = "open"
	panicFuseHalfOpen panicFuseState = "half_open"
)

type RuntimeOption func(*Runtime)

func WithRuntimeCACertPath(path string) RuntimeOption {
	return func(r *Runtime) {
		r.caCertPath = path
	}
}

func WithRuntimeReplayRegistry(reg *ReplayRegistry) RuntimeOption {
	return func(r *Runtime) {
		if reg != nil {
			r.replayRegistry = reg
		}
	}
}

func WithRuntimeDataplaneBridge(bridge *DataplaneBridge) RuntimeOption {
	return func(r *Runtime) {
		if bridge != nil {
			r.bridge = bridge
		}
	}
}

func WithRuntimeBackendClient(client *BackendClient) RuntimeOption {
	return func(r *Runtime) {
		r.backendClient = client
	}
}

func WithRuntimeLogExporter(exp *LogExporter) RuntimeOption {
	return func(r *Runtime) {
		r.logExporter = exp
	}
}

func WithRuntimeIngressOptions(opts ...IngressOption) RuntimeOption {
	return func(r *Runtime) {
		r.ingressOpts = append(r.ingressOpts, opts...)
	}
}

func WithRuntimeHTTPHandlerOptions(opts ...HTTPHandlerOption) RuntimeOption {
	return func(r *Runtime) {
		r.httpOpts = append(r.httpOpts, opts...)
	}
}

func WithRuntimePostgresHandlerOptions(opts ...PostgresHandlerOption) RuntimeOption {
	return func(r *Runtime) {
		r.postgresOpts = append(r.postgresOpts, opts...)
	}
}

func WithRuntimeMySQLHandlerOptions(opts ...MySQLHandlerOption) RuntimeOption {
	return func(r *Runtime) {
		r.mysqlOpts = append(r.mysqlOpts, opts...)
	}
}

func WithRuntimeRedisHandlerOptions(opts ...RedisHandlerOption) RuntimeOption {
	return func(r *Runtime) {
		r.redisOpts = append(r.redisOpts, opts...)
	}
}

func WithRuntimeHeartbeatInterval(d time.Duration) RuntimeOption {
	return func(r *Runtime) {
		if d > 0 {
			r.heartbeatInterval = d
		}
	}
}

func WithRuntimeEgressTargetResolver(fn func(remoteAddr net.Addr) (EgressTarget, bool)) RuntimeOption {
	return func(r *Runtime) {
		r.resolveEgressTarget = fn
	}
}

type Runtime struct {
	cfg                 Config
	caCertPath          string
	ca                  *EphemeralCA
	caPersistent        bool
	caLastError         string
	replayRegistry      *ReplayRegistry
	bridge              *DataplaneBridge
	backendClient       *BackendClient
	logExporter         *LogExporter
	ingress             *IngressListener
	httpHandler         *HTTPProtocolHandler
	postgresHandler     *PostgresProtocolHandler
	mysqlHandler        *MySQLProtocolHandler
	redisHandler        *RedisProtocolHandler
	handlersMu          sync.RWMutex
	handlers            []OutgoingProtocolHandler
	ingressOpts         []IngressOption
	httpOpts            []HTTPHandlerOption
	postgresOpts        []PostgresHandlerOption
	mysqlOpts           []MySQLHandlerOption
	redisOpts           []RedisHandlerOption
	resolveEgressTarget func(remoteAddr net.Addr) (EgressTarget, bool)
	heartbeatInterval   time.Duration
	dialRaw             func(ctx context.Context, network, address string) (net.Conn, error)
	log                 *slog.Logger

	mu                    sync.Mutex
	egressLns             []net.Listener
	activeConns           map[net.Conn]struct{}
	closing               bool
	proxyHealthy          bool
	fuseOpen              bool
	fuseState             panicFuseState
	panicTimes            []time.Time
	failOpenTransitions   uint64
	panicCount            uint64
	failOpenSince         time.Time
	activeConnsAtFailOpen int
	fuseOpenedAt          time.Time
	fuseCooldownUntil     time.Time
	fuseProbeUntil        time.Time
	fuseReopenCount       uint64
	fuseRecoveries        uint64
	permanentUnhealthy    bool
	lastHeartbeat         time.Time
	lastUnhealthyReason   string
	unknownMu             sync.Mutex
	unknownProtocols      map[string]*UnknownProtocolObservation
	wg                    sync.WaitGroup
	stopOnce              sync.Once
	stopped               chan struct{}
	wroteCAFile           bool
}

func NewRuntime(cfg Config, opts ...RuntimeOption) (*Runtime, error) {
	rawRecordRate := cfg.RecordRate
	cfg = cfg.WithDefaults()
	var dialer net.Dialer
	dialer.Timeout = defaultUpstreamDialTTL
	dialer.SetMultipathTCP(false)

	rt := &Runtime{
		cfg:               cfg,
		caCertPath:        DefaultCACertPath,
		replayRegistry:    SharedReplayRegistry(),
		bridge:            SharedDataplaneBridge(),
		heartbeatInterval: defaultHeartbeatInterval,
		dialRaw:           dialer.DialContext,
		log:               slog.With("component", "softprobe.Runtime"),
		activeConns:       make(map[net.Conn]struct{}),
		unknownProtocols:  make(map[string]*UnknownProtocolObservation),
		stopped:           make(chan struct{}),
	}
	for _, opt := range opts {
		opt(rt)
	}
	if RecordRateExceedsOne(rawRecordRate) {
		rt.log.Warn("softprobe record_rate clamped to 1.0",
			"configured", rawRecordRate,
			"effective", cfg.RecordRate)
	}

	if rt.backendClient == nil && rt.cfg.BackendURL != "" {
		bc, err := NewBackendClient(rt.cfg.BackendURL, WithIngestionKey(rt.cfg.IngestionKey))
		if err != nil {
			return nil, fmt.Errorf("initializing softprobe backend client: %w", err)
		}
		rt.backendClient = bc
	}
	if rt.logExporter == nil {
		rt.logExporter = NewLogExporter(rt.cfg, rt.replayRegistry)
	}

	ca, persistent, caErr, err := initRuntimeCA(rt.cfg.TLSIntercept, rt.log)
	if err != nil {
		return nil, err
	}
	rt.ca = ca
	rt.caPersistent = persistent
	rt.caLastError = caErr

	httpOpts := make([]HTTPHandlerOption, 0, len(rt.httpOpts)+2)
	httpOpts = append(httpOpts, WithHTTPExchangeCache(rt.bridge.ExchangeCache()))
	if rt.logExporter != nil {
		httpOpts = append(httpOpts, WithHTTPLogExporter(rt.logExporter))
	}
	httpOpts = append(httpOpts, rt.httpOpts...)

	rt.httpHandler = NewHTTPProtocolHandler(
		rt.cfg,
		rt.ca,
		rt.replayRegistry,
		rt.bridge.WriteTracker(),
		rt.backendClient,
		httpOpts...,
	)
	rt.httpHandler.onPanic = rt.recordPanic

	postgresOpts := make([]PostgresHandlerOption, 0, len(rt.postgresOpts)+2)
	postgresOpts = append(postgresOpts, WithPostgresExchangeCache(rt.bridge.ExchangeCache()))
	if rt.logExporter != nil {
		postgresOpts = append(postgresOpts, WithPostgresLogExporter(rt.logExporter))
	}
	postgresOpts = append(postgresOpts, rt.postgresOpts...)
	rt.postgresHandler = NewPostgresProtocolHandler(
		rt.cfg,
		rt.replayRegistry,
		rt.bridge.WriteTracker(),
		rt.backendClient,
		postgresOpts...,
	)

	mysqlOpts := make([]MySQLHandlerOption, 0, len(rt.mysqlOpts)+2)
	mysqlOpts = append(mysqlOpts, WithMySQLExchangeCache(rt.bridge.ExchangeCache()))
	if rt.logExporter != nil {
		mysqlOpts = append(mysqlOpts, WithMySQLLogExporter(rt.logExporter))
	}
	mysqlOpts = append(mysqlOpts, rt.mysqlOpts...)
	rt.mysqlHandler = NewMySQLProtocolHandler(
		rt.cfg,
		rt.replayRegistry,
		rt.bridge.WriteTracker(),
		rt.backendClient,
		mysqlOpts...,
	)

	redisOpts := make([]RedisHandlerOption, 0, len(rt.redisOpts)+2)
	redisOpts = append(redisOpts, WithRedisExchangeCache(rt.bridge.ExchangeCache()))
	if rt.logExporter != nil {
		redisOpts = append(redisOpts, WithRedisLogExporter(rt.logExporter))
	}
	redisOpts = append(redisOpts, rt.redisOpts...)
	rt.redisHandler = NewRedisProtocolHandler(
		rt.cfg,
		rt.replayRegistry,
		rt.bridge.WriteTracker(),
		rt.backendClient,
		redisOpts...,
	)

	rt.handlers = []OutgoingProtocolHandler{
		rt.mysqlHandler,
		rt.postgresHandler,
		rt.redisHandler,
		rt.httpHandler,
	}

	if rt.cfg.IngressProxyPort > 0 {
		ingressOpts := make([]IngressOption, 0, len(rt.ingressOpts)+1)
		if rt.logExporter != nil {
			ingressOpts = append(ingressOpts, WithIngressLogExporter(rt.logExporter))
		}
		ingressOpts = append(ingressOpts, rt.ingressOpts...)
		rt.ingress = NewIngressListener(
			rt.cfg,
			rt.replayRegistry,
			rt.backendClient,
			rt.bridge,
			ingressOpts...,
		)
		rt.ingress.onFailure = func(err error) {
			rt.markProxyUnhealthy("ingress listener failed", "error", err)
		}
		rt.ingress.onPanic = rt.recordPanic
	}

	return rt, nil
}

func initRuntimeCA(cfg TLSInterceptConfig, log *slog.Logger) (*EphemeralCA, bool, string, error) {
	if cfg.CACertFile != "" && cfg.CAKeyFile != "" {
		ca, err := LoadOrCreateCA(cfg.CACertFile, cfg.CAKeyFile)
		if err == nil {
			return ca, true, "", nil
		}
		log.Error("failed loading persistent softprobe TLS CA; falling back to ephemeral CA",
			"cert_file", cfg.CACertFile, "key_file", cfg.CAKeyFile, "error", err)
		ephemeral, fallbackErr := NewEphemeralCA()
		if fallbackErr != nil {
			return nil, false, err.Error(), fallbackErr
		}
		return ephemeral, false, err.Error(), nil
	}
	ca, err := NewEphemeralCA()
	if err != nil {
		return nil, false, "", err
	}
	return ca, false, "", nil
}

func (r *Runtime) RegisterProtocolHandler(handler OutgoingProtocolHandler) {
	if handler == nil {
		return
	}
	r.handlersMu.Lock()
	r.handlers = append([]OutgoingProtocolHandler{handler}, r.handlers...)
	r.handlersMu.Unlock()
}

func (r *Runtime) CA() *EphemeralCA {
	return r.ca
}

func (r *Runtime) HTTPHandler() *HTTPProtocolHandler {
	return r.httpHandler
}

func (r *Runtime) PostgresHandler() *PostgresProtocolHandler {
	return r.postgresHandler
}

func (r *Runtime) MySQLHandler() *MySQLProtocolHandler {
	return r.mysqlHandler
}

func (r *Runtime) RedisHandler() *RedisProtocolHandler {
	return r.redisHandler
}

func (r *Runtime) LogExporter() *LogExporter {
	return r.logExporter
}

func (r *Runtime) IngressAddr() net.Addr {
	if r.ingress == nil {
		return nil
	}
	return r.ingress.Addr()
}

func (r *Runtime) EgressAddr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.egressLns) == 0 {
		return nil
	}
	return r.egressLns[0].Addr()
}

func (r *Runtime) Start(ctx context.Context) error {
	if !r.cfg.Enabled {
		return nil
	}

	SetActiveCAPEM(r.ca.CAPEM())
	if r.caCertPath != "" {
		if err := r.ca.WritePEMFile(r.caCertPath); err != nil {
			r.log.Warn("failed writing softprobe ephemeral CA file", "path", r.caCertPath, "error", err)
		} else {
			r.wroteCAFile = true
		}
	}

	if r.ingress != nil {
		if err := r.ingress.Start(ctx); err != nil {
			SetActiveCAPEM(nil)
			return err
		}
	}

	if r.cfg.EgressProxyPort > 0 {
		if err := r.startEgressListeners(ctx); err != nil {
			if r.ingress != nil {
				_ = r.ingress.Close()
			}
			SetActiveCAPEM(nil)
			return err
		}
	}

	if r.backendClient != nil && r.cfg.AppID != "" {
		r.wg.Go(func() {
			r.heartbeatLoop(ctx)
		})
	}

	if r.ingress != nil || r.cfg.EgressProxyPort > 0 {
		r.enableProxyHealth()
		r.wg.Go(func() {
			r.proxyHealthLoop(ctx)
		})
	}

	return nil
}

func (r *Runtime) enableProxyHealth() {
	r.mu.Lock()
	if r.closing || r.fuseOpen {
		r.mu.Unlock()
		return
	}
	r.proxyHealthy = true
	r.lastHeartbeat = time.Now()
	err := r.bridge.ReportProxyHealth(true)
	r.mu.Unlock()
	if err != nil {
		r.log.Debug("failed reporting softprobe proxy healthy", "error", err)
	}
}

func (r *Runtime) reportProxyHealthHeartbeat() {
	r.mu.Lock()
	if !r.proxyHealthy || r.closing || r.fuseOpen {
		r.mu.Unlock()
		return
	}
	r.lastHeartbeat = time.Now()
	err := r.bridge.ReportProxyHealth(true)
	r.mu.Unlock()
	if err != nil {
		r.log.Debug("failed refreshing softprobe proxy health", "error", err)
	}
}

func (r *Runtime) markProxyUnhealthy(reason string, attrs ...any) {
	r.mu.Lock()
	changed := r.proxyHealthy
	r.proxyHealthy = false
	r.permanentUnhealthy = true
	if changed {
		r.failOpenTransitions++
		r.lastUnhealthyReason = reason
		r.failOpenSince = time.Now()
		r.activeConnsAtFailOpen = len(r.activeConns)
	}
	activeConns := len(r.activeConns)
	failOpenSince := r.failOpenSince
	err := r.bridge.ReportProxyHealth(false)
	r.mu.Unlock()
	if changed {
		args := append([]any{"reason", reason, "active_conns", activeConns, "fail_open_since", failOpenSince}, attrs...)
		r.log.Warn("softprobe dataplane unhealthy, failing open", args...)
	}
	if err != nil {
		r.log.Debug("failed reporting softprobe proxy unhealthy", "error", err)
	}
}

func (r *Runtime) proxyHealthLoop(ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logRecoveredPanic(r.log, "proxy-health", recovered)
		}
	}()
	ticker := time.NewTicker(defaultProxyHealthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopped:
			return
		case <-ticker.C:
			r.tickPanicFuse(time.Now())
			r.reportProxyHealthHeartbeat()
		}
	}
}

func (r *Runtime) recordPanic(component string) {
	now := time.Now()
	fuseCfg := r.cfg.PanicFuse.withDefaults()
	cutoff := now.Add(-fuseCfg.Window)
	r.mu.Lock()
	r.panicCount++
	kept := r.panicTimes[:0]
	for _, t := range r.panicTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	r.panicTimes = kept
	activeConns := len(r.activeConns)
	state := r.panicFuseStateLocked()
	opened := false
	reopened := false
	var reportErr error
	switch {
	case state == panicFuseHalfOpen:
		opened = true
		reopened = true
		r.fuseState = panicFuseOpen
		r.fuseOpen = true
		if r.proxyHealthy {
			r.failOpenTransitions++
		}
		r.proxyHealthy = false
		r.lastUnhealthyReason = "panic fuse reopened after half-open probe"
		r.failOpenSince = now
		r.activeConnsAtFailOpen = activeConns
		r.fuseOpenedAt = now
		r.fuseReopenCount++
		r.fuseProbeUntil = time.Time{}
		r.fuseCooldownUntil = r.nextFuseCooldownLocked(now, fuseCfg)
		reportErr = r.bridge.ReportProxyHealth(false)
	case state == panicFuseClosed && len(kept) >= fuseCfg.Threshold:
		opened = true
		r.fuseState = panicFuseOpen
		r.fuseOpen = true
		if r.proxyHealthy {
			r.failOpenTransitions++
		}
		r.proxyHealthy = false
		r.lastUnhealthyReason = "panic fuse opened"
		r.failOpenSince = now
		r.activeConnsAtFailOpen = activeConns
		r.fuseOpenedAt = now
		r.fuseCooldownUntil = r.nextFuseCooldownLocked(now, fuseCfg)
		reportErr = r.bridge.ReportProxyHealth(false)
	}
	reopenCount := r.fuseReopenCount
	cooldownUntil := r.fuseCooldownUntil
	r.mu.Unlock()
	if !opened {
		return
	}
	if reopened {
		r.log.Error("softprobe dataplane fuse reopened after half-open panic",
			"scope", component,
			"active_conns", activeConns,
			"fail_open_since", now,
			"fuse_state", string(panicFuseOpen),
			"reopen_count", reopenCount,
			"cooldown_until", cooldownUntil,
			"threshold", fuseCfg.Threshold,
			"window", fuseCfg.Window)
	} else {
		r.log.Error("softprobe dataplane fuse opened: failing open after repeated panics",
			"scope", component,
			"active_conns", activeConns,
			"fail_open_since", now,
			"fuse_state", string(panicFuseOpen),
			"reopen_count", reopenCount,
			"cooldown_until", cooldownUntil,
			"threshold", fuseCfg.Threshold,
			"window", fuseCfg.Window)
	}
	if reportErr != nil {
		r.log.Debug("failed reporting softprobe proxy unhealthy", "error", reportErr)
	}
}

func (r *Runtime) panicFuseStateLocked() panicFuseState {
	if r.fuseState == "" {
		return panicFuseClosed
	}
	return r.fuseState
}

func (r *Runtime) nextFuseCooldownLocked(now time.Time, cfg PanicFuseConfig) time.Time {
	if cfg.Cooldown <= 0 {
		return time.Time{}
	}
	delay := cfg.Cooldown
	for i := uint64(0); i < r.fuseReopenCount && delay < maxPanicFuseCooldown; i++ {
		delay *= 2
	}
	if delay > maxPanicFuseCooldown {
		delay = maxPanicFuseCooldown
	}
	return now.Add(delay)
}

func (r *Runtime) tickPanicFuse(now time.Time) {
	fuseCfg := r.cfg.PanicFuse.withDefaults()
	r.mu.Lock()
	state := r.panicFuseStateLocked()
	var (
		startedProbe bool
		recovered    bool
		reportErr    error
	)
	switch state {
	case panicFuseOpen:
		if r.closing || r.permanentUnhealthy || fuseCfg.Cooldown <= 0 ||
			r.fuseCooldownUntil.IsZero() || now.Before(r.fuseCooldownUntil) {
			r.mu.Unlock()
			return
		}
		r.fuseState = panicFuseHalfOpen
		r.fuseOpen = false
		r.proxyHealthy = true
		r.lastHeartbeat = now
		r.fuseCooldownUntil = time.Time{}
		r.fuseProbeUntil = now.Add(fuseCfg.ProbeWindow)
		r.panicTimes = nil
		reportErr = r.bridge.ReportProxyHealth(true)
		startedProbe = true
	case panicFuseHalfOpen:
		if r.closing || now.Before(r.fuseProbeUntil) {
			r.mu.Unlock()
			return
		}
		r.fuseState = panicFuseClosed
		r.fuseOpen = false
		r.fuseProbeUntil = time.Time{}
		r.fuseCooldownUntil = time.Time{}
		r.fuseOpenedAt = time.Time{}
		r.fuseReopenCount = 0
		r.fuseRecoveries++
		r.panicTimes = nil
		r.lastUnhealthyReason = ""
		r.failOpenSince = time.Time{}
		r.activeConnsAtFailOpen = 0
		recovered = true
	default:
	}
	r.mu.Unlock()
	if reportErr != nil {
		r.log.Debug("failed reporting softprobe recovery probe health", "error", reportErr)
	}
	if startedProbe {
		r.log.Info("softprobe dataplane panic fuse half-open probe started",
			"fuse_state", string(panicFuseHalfOpen),
			"probe_until", now.Add(fuseCfg.ProbeWindow))
	}
	if recovered {
		r.log.Info("softprobe dataplane panic fuse recovered", "fuse_state", string(panicFuseClosed))
	}
}

func (r *Runtime) Run(ctx context.Context) error {
	if err := r.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	return r.Close()
}

func (r *Runtime) Close() error {
	var (
		errs         []error
		closeBackend bool
	)
	r.stopOnce.Do(func() {
		closeBackend = true
		close(r.stopped)
		SetActiveCAPEM(nil)
		r.mu.Lock()
		r.closing = true
		r.proxyHealthy = false
		healthErr := r.bridge.ReportProxyHealth(false)
		r.mu.Unlock()
		if healthErr != nil {
			r.log.Debug("failed reporting softprobe proxy unhealthy", "error", healthErr)
		}
		if r.ingress != nil {
			if err := r.ingress.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		r.mu.Lock()
		lns := r.egressLns
		r.egressLns = nil
		conns := make([]net.Conn, 0, len(r.activeConns))
		for c := range r.activeConns {
			conns = append(conns, c)
		}
		r.activeConns = nil
		r.mu.Unlock()
		for _, ln := range lns {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if r.httpHandler != nil {
			r.httpHandler.Close()
		}
		if r.wroteCAFile && r.caCertPath != "" && r.caCertPath != r.cfg.TLSIntercept.CACertFile {
			_ = os.Remove(r.caCertPath)
		}
	})
	r.wg.Wait()
	if closeBackend {
		remaining := 0
		var flushErr error
		if r.logExporter != nil {
			flushTimeout := r.cfg.EffectiveFlushTimeout()
			flushCtx, cancel := context.WithTimeout(context.Background(), flushTimeout)
			remaining, flushErr = r.logExporter.Drain(flushCtx)
			cancel()
		}
		if flushErr != nil || remaining > 0 {
			r.log.Warn("softprobe shutdown flush incomplete", "remaining", remaining, "error", flushErr)
		} else {
			r.log.Info("softprobe shutdown flush complete", "remaining", remaining)
		}
		if r.backendClient != nil {
			r.backendClient.Close()
		}
	}
	return errors.Join(errs...)
}

func (r *Runtime) startEgressListeners(ctx context.Context) error {
	v4Addr := fmt.Sprintf("127.0.0.1:%d", r.cfg.EgressProxyPort)
	ln4, err := ListenNonMPTCP(ctx, "tcp4", v4Addr)
	if err != nil {
		return fmt.Errorf("listening on softprobe egress %s: %w", v4Addr, err)
	}
	boundPort := extractPortFromAddr(ln4.Addr())
	lns := []net.Listener{ln4}

	if boundPort > 0 {
		v6Addr := fmt.Sprintf("[::1]:%d", boundPort)
		if ln6, err6 := ListenNonMPTCP(ctx, "tcp6", v6Addr); err6 == nil {
			lns = append(lns, ln6)
		}
	}

	r.mu.Lock()
	r.egressLns = lns
	r.mu.Unlock()

	for _, ln := range lns {
		r.wg.Add(1)
		go func(listener net.Listener) {
			defer r.wg.Done()
			defer func() {
				if recovered := recover(); recovered != nil {
					r.recordPanic("egress-accept")
					logRecoveredPanic(r.log, "egress-accept", recovered, "listener", listener.Addr())
					r.markProxyUnhealthy("egress accept loop panicked", "listener", listener.Addr())
				}
			}()
			r.acceptEgressLoop(ctx, listener)
		}(ln)
	}
	return nil
}

func (r *Runtime) trackEgressConn(c net.Conn, add bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if add {
		if r.closing || r.activeConns == nil {
			return false
		}
		r.activeConns[c] = struct{}{}
		return true
	}
	if r.activeConns != nil {
		delete(r.activeConns, c)
	}
	return true
}

func (r *Runtime) acceptEgressLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-r.stopped:
				return
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				r.markProxyUnhealthy("egress listener closed", "listener", ln.Addr())
				return
			}
			r.log.Debug("softprobe egress accept error", "error", err)
			continue
		}

		if !r.trackEgressConn(conn, true) {
			_ = conn.Close()
			return
		}

		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			defer r.trackEgressConn(c, false)
			r.handleEgressConn(ctx, c)
		}(conn)
	}
}

func (r *Runtime) lookupEgressTarget(remoteAddr net.Addr) (EgressTarget, bool) {
	if r.resolveEgressTarget != nil {
		return r.resolveEgressTarget(remoteAddr)
	}
	return r.bridge.LookupEgressTarget(remoteAddr)
}

func (r *Runtime) handleEgressConn(ctx context.Context, rawConn net.Conn) {
	defer func() { _ = rawConn.Close() }()
	defer recoverPanic(r.log, "egress", r.recordPanic, "remote", rawConn.RemoteAddr())

	target, ok := r.lookupEgressTarget(rawConn.RemoteAddr())
	if !ok || !target.AddrPort.IsValid() {
		r.log.Debug("dropping egress connection without original destination", "remote", rawConn.RemoteAddr())
		return
	}

	origPort := target.AddrPort.Port()
	r.handlersMu.RLock()
	handlers := slices.Clone(r.handlers)
	r.handlersMu.RUnlock()

	serverFirst := false
	for _, handler := range handlers {
		if sf, ok := handler.(ServerFirstProtocolHandler); ok && sf.IsServerFirstPort(origPort) {
			serverFirst = true
			break
		}
	}

	cc := NewCountingConn(rawConn)
	br := acquireProxyReader(cc, origPort)
	discardReader := false
	defer func() {
		if discardReader {
			// An upstream transport goroutine may still be reading this
			// bufio.Reader; abandon it instead of mutating or pooling it.
			return
		}
		releaseProxyReader(br)
	}()

	var peek []byte
	if !serverFirst {
		peekTimeout := defaultEgressPeekTimeout
		if origPort == 443 {
			peekTimeout = defaultTLSPeekTimeout
		}
		_ = rawConn.SetReadDeadline(time.Now().Add(peekTimeout))
		peek, _ = br.Peek(min(defaultProxyBufSize, 8))
		_ = rawConn.SetReadDeadline(time.Time{})
	}

	oc := OutgoingConnectionContext{
		ClientConn:       cc,
		BufReader:        br,
		SockCookie:       target.SockCookie,
		OrigDst:          target.AddrPort,
		CallerPID:        target.PID,
		discardBufReader: &discardReader,
	}

	for _, handler := range handlers {
		if handler.CanHandle(peek, origPort) {
			if err := r.invokeEgressHandler(handler, ctx, oc); err != nil {
				discardReader = true
				r.log.Debug("egress protocol handler finished with error", "handler", handler.Name(), "orig_dst", target.AddrPort, "error", err)
			}
			return
		}
	}

	r.recordUnknownProtocol(target, peek)
	upConn, err := r.dialRaw(ctx, "tcp", target.AddrPort.String())
	if err != nil {
		r.log.Debug("failed dialing original destination for TCP passthrough", "orig_dst", target.AddrPort, "error", err)
		return
	}
	defer func() { _ = upConn.Close() }()
	spliceConnections(cc, br, upConn, r.recordPanic)
}

func (r *Runtime) recordUnknownProtocol(target EgressTarget, peek []byte) {
	if r.cfg.UnknownProtocolPolicy != UnknownProtocolLog {
		return
	}
	port := uint16(0)
	destination := ""
	if target.AddrPort.IsValid() {
		port = target.AddrPort.Port()
		destination = target.AddrPort.String()
	}
	fingerprint := unknownProtocolFingerprint(peek)
	key := fmt.Sprintf("%d|%s|%d|%s", target.PID, destination, port, fingerprint)
	now := time.Now()

	r.unknownMu.Lock()
	obs, exists := r.unknownProtocols[key]
	if !exists {
		if len(r.unknownProtocols) >= maxUnknownProtocols {
			r.evictOldestUnknownProtocolLocked()
		}
		obs = &UnknownProtocolObservation{
			PID:           target.PID,
			Destination:   destination,
			Port:          port,
			Fingerprint:   fingerprint,
			PreambleBytes: len(peek),
			FirstSeen:     now,
		}
		r.unknownProtocols[key] = obs
	}
	obs.Count++
	obs.LastSeen = now
	r.unknownMu.Unlock()

	if !exists {
		r.log.Info("softprobe unknown egress protocol, passing through",
			"pid", target.PID,
			"orig_dst", destination,
			"port", port,
			"fingerprint", fingerprint,
			"preamble_len", len(peek))
	}
}

func (r *Runtime) evictOldestUnknownProtocolLocked() {
	var oldestKey string
	var oldest time.Time
	for key, obs := range r.unknownProtocols {
		if oldestKey == "" || obs.LastSeen.Before(oldest) {
			oldestKey = key
			oldest = obs.LastSeen
		}
	}
	if oldestKey != "" {
		delete(r.unknownProtocols, oldestKey)
	}
}

func unknownProtocolFingerprint(peek []byte) string {
	if len(peek) == 0 {
		return "empty"
	}
	n := min(len(peek), 8)
	sum := sha256.Sum256(peek[:n])
	return hex.EncodeToString(sum[:4])
}

func (r *Runtime) invokeEgressHandler(handler OutgoingProtocolHandler, ctx context.Context, oc OutgoingConnectionContext) (err error) {
	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}
		if stats := handlerStats(handler); stats != nil {
			stats.Panics.Add(1)
		}
		r.recordPanic("egress:" + handler.Name())
		logRecoveredPanic(r.log, "egress:"+handler.Name(), recovered,
			"orig_dst", oc.OrigDst, "remote", oc.ClientConn.RemoteAddr())
		err = fmt.Errorf("softprobe handler %s panicked: %v", handler.Name(), recovered)
	}()
	return handler.HandleConnection(ctx, oc)
}

type handlerStatsProvider interface {
	Stats() *EgressStats
}

func handlerStats(handler OutgoingProtocolHandler) *EgressStats {
	if provider, ok := handler.(handlerStatsProvider); ok {
		return provider.Stats()
	}
	return nil
}

func (r *Runtime) heartbeatLoop(ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logRecoveredPanic(r.log, "heartbeat", recovered)
		}
	}()
	host, _ := os.Hostname()
	send := func(status string) {
		hbCtx, cancel := context.WithTimeout(context.Background(), defaultHeartbeatTimeout)
		defer cancel()
		_, err := r.backendClient.SendAgentStatus(hbCtx, AgentStatusPayload{
			AppID:       r.cfg.AppID,
			Host:        host,
			CurrentRate: strconv.FormatFloat(r.cfg.RecordRate, 'f', -1, 64),
			AgentStatus: status,
		})
		if err != nil {
			r.log.Debug("failed sending softprobe agent heartbeat", "status", status, "error", err)
		}
	}

	r.bootstrapAgentLoad(host)
	send("START")
	ticker := time.NewTicker(r.heartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			send("SHUTDOWN")
			return
		case <-r.stopped:
			send("SHUTDOWN")
			return
		case <-ticker.C:
			send("WORKING")
		}
	}
}

func (r *Runtime) bootstrapAgentLoad(host string) {
	baseURL := strings.TrimRight(strings.TrimSpace(r.cfg.BackendURL), "/")
	appID := strings.TrimSpace(r.cfg.AppID)
	if baseURL == "" || appID == "" {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"appId":         appID,
		"host":          host,
		"recordVersion": defaultRecordVersion,
		"agentStatus":   "WORKING",
		"status":        1,
	})
	if err != nil {
		return
	}
	loadCtx, cancel := context.WithTimeout(context.Background(), defaultHeartbeatTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(loadCtx, http.MethodPost, baseURL+"/api/config/agent/load", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if authVal := FormatBearerAuthHeader(r.cfg.IngestionKey); authVal != "" {
		req.Header.Set("Authorization", authVal)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.log.Debug("failed bootstrapping softprobe agent config", "error", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}
