// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe

import (
	"net/netip"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

const (
	sqlNormalizeCacheSize = 1024
	sqlNormalizeCacheTTL  = 10 * time.Minute
	maxCachedSQLLength    = 4096
)

type sqlNormalizeCache struct {
	entries *expirable.LRU[string, string]
}

func newSQLNormalizeCache() *sqlNormalizeCache {
	return &sqlNormalizeCache{
		entries: expirable.NewLRU[string, string](sqlNormalizeCacheSize, nil, sqlNormalizeCacheTTL),
	}
}

func (c *sqlNormalizeCache) normalize(sql string) string {
	if c == nil || len(sql) == 0 || len(sql) > maxCachedSQLLength {
		return NormalizeSQL(sql)
	}
	if normalized, ok := c.entries.Get(sql); ok {
		return normalized
	}
	normalized := NormalizeSQL(sql)
	c.entries.Add(sql, normalized)
	return normalized
}

func (c *sqlNormalizeCache) len() int {
	if c == nil || c.entries == nil {
		return 0
	}
	return c.entries.Len()
}

var sharedSQLNormalizeCache = newSQLNormalizeCache()

func normalizeSQLCached(sql string) string {
	return sharedSQLNormalizeCache.normalize(sql)
}

func upstreamDialNetwork(addr netip.Addr) string {
	if addr.Is4() {
		return "tcp4"
	}
	if addr.Is6() && !addr.Is4In6() {
		return "tcp6"
	}
	return "tcp"
}
