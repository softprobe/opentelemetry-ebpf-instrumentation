// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"maps"
	"slices"
	"time"
)

type HandlerStatus struct {
	LiveForwards     uint64 `json:"live_forwards"`
	MockHits         uint64 `json:"mock_hits"`
	MustMockBlocks   uint64 `json:"must_mock_blocks"`
	SkipMockForwards uint64 `json:"skip_mock_forwards"`
	EmptyMissBlocks  uint64 `json:"empty_miss_blocks"`
	UpstreamDials    uint64 `json:"upstream_dials"`
	Panics           uint64 `json:"panics"`
}

type UnknownProtocolObservation struct {
	PID           uint32    `json:"pid"`
	Destination   string    `json:"destination"`
	Port          uint16    `json:"port"`
	Fingerprint   string    `json:"fingerprint"`
	PreambleBytes int       `json:"preamble_bytes"`
	Count         uint64    `json:"count"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}

type Status struct {
	Enabled                bool                         `json:"enabled"`
	ProxyHealthy           bool                         `json:"proxy_healthy"`
	FuseOpen               bool                         `json:"fuse_open"`
	FailOpenTransitions    uint64                       `json:"fail_open_transitions"`
	PanicCount             uint64                       `json:"panic_count"`
	LastHeartbeat          time.Time                    `json:"last_heartbeat,omitempty"`
	LastUnhealthyReason    string                       `json:"last_unhealthy_reason,omitempty"`
	IngressAddr            string                       `json:"ingress_addr,omitempty"`
	EgressAddr             string                       `json:"egress_addr,omitempty"`
	ActiveConns            int                          `json:"active_conns"`
	ExchangeEvictions      uint64                       `json:"exchange_evictions"`
	ExchangeRouteOverflows uint64                       `json:"exchange_route_overflows"`
	LogRecordsDropped      uint64                       `json:"log_records_dropped"`
	MockersDropped         uint64                       `json:"mockers_dropped"`
	Handlers               map[string]HandlerStatus     `json:"handlers,omitempty"`
	UnknownProtocols       []UnknownProtocolObservation `json:"unknown_protocols,omitempty"`
}

func (r *Runtime) Status() Status {
	if r == nil {
		return Status{}
	}

	r.mu.Lock()
	status := Status{
		Enabled:             r.cfg.Enabled,
		ProxyHealthy:        r.proxyHealthy,
		FuseOpen:            r.fuseOpen,
		FailOpenTransitions: r.failOpenTransitions,
		PanicCount:          r.panicCount,
		LastHeartbeat:       r.lastHeartbeat,
		LastUnhealthyReason: r.lastUnhealthyReason,
		ActiveConns:         len(r.activeConns),
		LogRecordsDropped:   logRecordsDroppedTotal.Load(),
		MockersDropped:      mockersDroppedTotal.Load(),
	}
	r.mu.Unlock()

	if r.bridge != nil {
		if cache := r.bridge.ExchangeCache(); cache != nil {
			status.ExchangeEvictions = cache.Evictions()
			status.ExchangeRouteOverflows = cache.RouteOverflows()
		}
	}

	if r.ingress != nil {
		if addr := r.ingress.Addr(); addr != nil {
			status.IngressAddr = addr.String()
		}
	}
	if addr := r.EgressAddr(); addr != nil {
		status.EgressAddr = addr.String()
	}
	status.Handlers = r.handlerStatuses()
	status.UnknownProtocols = r.unknownProtocolStatus()
	return status
}

func (r *Runtime) handlerStatuses() map[string]HandlerStatus {
	r.handlersMu.RLock()
	handlers := slices.Clone(r.handlers)
	r.handlersMu.RUnlock()

	out := make(map[string]HandlerStatus, len(handlers))
	for _, handler := range handlers {
		stats := handlerStats(handler)
		if stats == nil {
			continue
		}
		out[handler.Name()] = HandlerStatus{
			LiveForwards:     stats.LiveForwards.Load(),
			MockHits:         stats.MockHits.Load(),
			MustMockBlocks:   stats.MustMockBlocks.Load(),
			SkipMockForwards: stats.SkipMockForwards.Load(),
			EmptyMissBlocks:  stats.EmptyMissBlocks.Load(),
			UpstreamDials:    stats.UpstreamDials.Load(),
			Panics:           stats.Panics.Load(),
		}
	}
	return out
}

func (r *Runtime) unknownProtocolStatus() []UnknownProtocolObservation {
	r.unknownMu.Lock()
	defer r.unknownMu.Unlock()
	if len(r.unknownProtocols) == 0 {
		return nil
	}
	keys := slices.Sorted(maps.Keys(r.unknownProtocols))
	out := make([]UnknownProtocolObservation, 0, len(keys))
	for _, key := range keys {
		obs := r.unknownProtocols[key]
		if obs != nil {
			out = append(out, *obs)
		}
	}
	return out
}
