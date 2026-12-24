// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

const (
	TLSInterceptModeAllowlist = "allowlist"
	TLSInterceptModeAll       = "all"

	defaultTLSBypassTTL     = 5 * time.Minute
	maxTLSBypassEntries     = 1024
	maxTLSClientHelloBytes  = 16 * 1024
	defaultTLSServerNameLen = 255
)

type tlsDecision int

const (
	tlsDecisionIntercept tlsDecision = iota
	tlsDecisionPassthroughPort
	tlsDecisionPassthroughHost
	tlsDecisionNotAllowlisted
	tlsDecisionBypass
)

func (d tlsDecision) String() string {
	switch d {
	case tlsDecisionIntercept:
		return "intercept"
	case tlsDecisionPassthroughPort:
		return "port_not_configured"
	case tlsDecisionPassthroughHost:
		return "passthrough_host"
	case tlsDecisionNotAllowlisted:
		return "not_allowlisted"
	case tlsDecisionBypass:
		return "handshake_bypass"
	default:
		return "unknown"
	}
}

type hostPattern struct {
	raw      string
	wildcard bool
	suffix   string
	ip       netip.Addr
}

func parseHostPattern(raw string) (hostPattern, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return hostPattern{}, fmt.Errorf("host pattern must not be empty")
	}
	normalized := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if strings.HasPrefix(normalized, "*.") {
		rest := normalized[2:]
		if rest == "" || strings.Contains(rest, "*") || strings.ContainsAny(rest, " /\\:") {
			return hostPattern{}, fmt.Errorf("invalid host pattern %q", raw)
		}
		if addr, err := netip.ParseAddr(rest); err == nil && addr.IsValid() {
			return hostPattern{}, fmt.Errorf("invalid wildcard IP host pattern %q", raw)
		}
		return hostPattern{raw: normalized, wildcard: true, suffix: "." + rest}, nil
	}
	if strings.Contains(normalized, "*") || strings.ContainsAny(normalized, " /\\") {
		return hostPattern{}, fmt.Errorf("invalid host pattern %q", raw)
	}
	if addr, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(normalized, "]"), "[")); err == nil && addr.IsValid() {
		return hostPattern{raw: normalized, ip: addr.Unmap()}, nil
	}
	if strings.Contains(normalized, ":") {
		if host, _, err := net.SplitHostPort(normalized); err == nil {
			normalized = strings.ToLower(host)
		}
	}
	if normalized == "" || strings.ContainsAny(normalized, " \\") {
		return hostPattern{}, fmt.Errorf("invalid host pattern %q", raw)
	}
	return hostPattern{raw: normalized}, nil
}

func (p hostPattern) matches(host string) bool {
	if host == "" {
		return false
	}
	if p.ip.IsValid() {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Unmap() == p.ip
	}
	normalized := normalizeTLSDNSName(host)
	if p.wildcard {
		return strings.HasSuffix(normalized, p.suffix) && len(normalized) > len(p.suffix)
	}
	return normalized == p.raw
}

func normalizeTLSDNSName(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if addr, err := netip.ParseAddr(h); err == nil && addr.IsValid() {
		return addr.Unmap().String()
	}
	return h
}

type tlsPolicy struct {
	mode        string
	hosts       []hostPattern
	passthrough []hostPattern
	ports       map[uint16]struct{}
}

func newTLSPolicy(cfg TLSInterceptConfig) (*tlsPolicy, error) {
	cfg = cfg.withDefaults()
	policy := &tlsPolicy{
		mode:  cfg.Mode,
		ports: make(map[uint16]struct{}, len(cfg.Ports)),
	}
	for _, raw := range cfg.Hosts {
		pattern, err := parseHostPattern(raw)
		if err != nil {
			return nil, err
		}
		policy.hosts = append(policy.hosts, pattern)
	}
	for _, raw := range cfg.PassthroughHosts {
		pattern, err := parseHostPattern(raw)
		if err != nil {
			return nil, err
		}
		policy.passthrough = append(policy.passthrough, pattern)
	}
	for _, port := range cfg.Ports {
		if port >= 1 && port <= 65535 {
			policy.ports[uint16(port)] = struct{}{}
		}
	}
	return policy, nil
}

func (p *tlsPolicy) evaluate(origDst netip.AddrPort, sni string) tlsDecision {
	if p == nil {
		return tlsDecisionPassthroughPort
	}
	if _, ok := p.ports[origDst.Port()]; !ok {
		return tlsDecisionPassthroughPort
	}
	sniHost := normalizeTLSDNSName(sni)
	destHost := ""
	if origDst.IsValid() {
		destHost = origDst.Addr().Unmap().String()
	}
	if matchesAnyHostPattern(p.passthrough, sniHost, destHost) {
		return tlsDecisionPassthroughHost
	}
	if p.mode == TLSInterceptModeAll {
		return tlsDecisionIntercept
	}
	if matchesAnyHostPattern(p.hosts, sniHost, destHost) {
		return tlsDecisionIntercept
	}
	return tlsDecisionNotAllowlisted
}

func (p *tlsPolicy) interceptsNothing() bool {
	return p != nil && p.mode == TLSInterceptModeAllowlist && len(p.hosts) == 0
}

func matchesAnyHostPattern(patterns []hostPattern, hosts ...string) bool {
	for _, pattern := range patterns {
		for _, host := range hosts {
			if pattern.matches(host) {
				return true
			}
		}
	}
	return false
}

type tlsBypassCache struct {
	entries *expirable.LRU[string, struct{}]
}

func newTLSBypassCache() *tlsBypassCache {
	return newTLSBypassCacheWithTTL(defaultTLSBypassTTL)
}

func newTLSBypassCacheWithTTL(ttl time.Duration) *tlsBypassCache {
	if ttl <= 0 {
		ttl = defaultTLSBypassTTL
	}
	return &tlsBypassCache{
		entries: expirable.NewLRU[string, struct{}](maxTLSBypassEntries, nil, ttl),
	}
}

func tlsBypassKey(origDst netip.AddrPort, sni string) string {
	return origDst.String() + "|" + normalizeTLSDNSName(sni)
}

func (c *tlsBypassCache) mark(origDst netip.AddrPort, sni string) {
	if c == nil {
		return
	}
	c.entries.Add(tlsBypassKey(origDst, sni), struct{}{})
}

func (c *tlsBypassCache) bypassed(origDst netip.AddrPort, sni string) bool {
	if c == nil {
		return false
	}
	_, ok := c.entries.Get(tlsBypassKey(origDst, sni))
	return ok
}

func (c *tlsBypassCache) active() int {
	if c == nil {
		return 0
	}
	return c.entries.Len()
}
