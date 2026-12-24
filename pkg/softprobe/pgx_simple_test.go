// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

type pgSimpleConn struct {
	net.Conn
	response *bytes.Reader
	port     int
}

func (c pgSimpleConn) Read(p []byte) (int, error)  { return c.response.Read(p) }
func (c pgSimpleConn) Write(p []byte) (int, error) { return len(p), nil }
func (c pgSimpleConn) RemoteAddr() net.Addr        { return &net.TCPAddr{Port: c.port} }

func captureSimpleQuery(t *testing.T, cache *HTTPExchangeCache, traceID [16]byte, port int, query, title string) {
	t.Helper()
	tracker := NewWriteContextTracker(8, time.Minute)
	tracker.RecordWrite(SocketWriteContext{SockCookie: 1, TraceID: traceID})
	handler := NewPostgresProtocolHandler(Config{}, NewReplayRegistry(8, time.Minute), tracker, nil, WithPostgresExchangeCache(cache))
	reply := encodePostgresResultWire(query, &DatabaseResult{
		Columns: []DatabaseColumn{{Name: "title", TypeOID: pgOIDText}},
		Rows:    [][]any{{title}},
	}, nil, true)
	state := &pgConnState{dbName: "traveldb", upConn: pgSimpleConn{response: bytes.NewReader(reply)}}
	oc := OutgoingConnectionContext{SockCookie: 1, ClientConn: NewCountingConn(pgSimpleConn{port: port})}
	frame := buildPGSimpleQueryFrame(query)
	require.NoError(t, handler.handleSimpleQuery(t.Context(), oc, state, frame[5:], frame, 0, uint64(len(frame))))
}

func TestPGXSimpleQueryRecord(t *testing.T) {
	const query = "SELECT title FROM catalog_items WHERE id = $1"
	const wireSQL = "SELECT title FROM catalog_items WHERE id =  '3' "
	traceID := [16]byte{1}
	cache := NewHTTPExchangeCache(8, time.Minute)
	captureSimpleQuery(t, cache, traceID, 54101, wireSQL, "Travel Package 3")
	enricher := NewSpanEnricher(Config{Enabled: true, AppID: "go-store", RecordRate: 1}, NewReplayRegistry(8, time.Minute))
	enricher.SetExchangeCache(cache)
	span := &request.Span{
		Type:      request.EventTypeSQLClient,
		SubType:   int(request.DBPostgres),
		Method:    "SELECT",
		Path:      "catalog_items",
		Statement: query,
	}
	mocker := enricher.EnrichSpan(span, traceID, [8]byte{2}, 100, 200).Mocker
	require.NotNil(t, mocker)
	assert.Equal(t, "traveldb", mocker.TargetRequest.AttributeString(AttrDBName))
	assert.Equal(t, "SELECT title FROM catalog_items WHERE id = '3'", mocker.TargetRequest.Body)
	result, err := DecodeDatabaseResult(mocker)
	require.NoError(t, err)
	assert.Equal(t, [][]any{{"Travel Package 3"}}, result.Rows)

	_, duplicate := cache.ConsumeDatabaseForConn(traceID, 54101, wireSQL, "SELECT", "catalog_items")
	assert.False(t, duplicate)
}

func TestPGXSimpleQueryIsolation(t *testing.T) {
	traceID := [16]byte{1}
	cache := NewHTTPExchangeCache(8, time.Minute)
	const wireSQL = "SELECT title FROM catalog_items WHERE id =  '3'  AND region='us'"
	const query = "SELECT title FROM catalog_items WHERE id = $1 AND region='us'"
	cache.RecordDatabase(traceID, CapturedDatabaseExchange{ClientPort: 54101, DBName: "otherdb", SQL: wireSQL})
	captureSimpleQuery(t, cache, traceID, 54101, wireSQL, "Travel Package 3")
	for _, test := range []struct {
		trace [16]byte
		port  uint16
		sql   string
	}{
		{[16]byte{2}, 54101, query},
		{traceID, 54102, query},
		{traceID, 54101, "SELECT title FROM catalog_items WHERE id = $1 AND region='ca'"},
		{traceID, 54101, "SELECT title FROM catalog_items WHERE id = $1"},
		{traceID, 54101, "SELECT title FROM catalog_items WHERE item_id = $1 AND region='us'"},
	} {
		_, ok := cache.ConsumeDatabaseForConn(test.trace, test.port, test.sql, "SELECT", "catalog_items")
		require.False(t, ok, "%+v", test)
	}
	match, ok := cache.ConsumeDatabaseForConn(traceID, 54101, query, "SELECT", "catalog_items")
	require.True(t, ok)
	assert.Equal(t, "traveldb", match.DBName)
	assert.Equal(t, wireSQL, match.SQL)
	_, ok = cache.ConsumeDatabase(traceID, query, "SELECT", "catalog_items")
	assert.False(t, ok)
	other, ok := cache.ConsumeDatabase(traceID, wireSQL, "SELECT", "catalog_items")
	require.True(t, ok)
	assert.Equal(t, "otherdb", other.DBName)
}

func TestPGXSimpleQuerySubstitutions(t *testing.T) {
	traceID := [16]byte{1}
	for _, test := range []struct {
		span, wire string
		match      bool
	}{
		{"SELECT $2::text,$1,$2", "SELECT  'O''Brien' ::text, null , 'O''Brien' ", true},
		{"SELECT $1,$1", "SELECT  'x' , 'y' ", false},
		{"SELECT $1", "SELECT  'x' || 'y' ", false},
		{"SELECT '$1'", "SELECT ' null '", false},
		{"SELECT 1 /* $1 */", "SELECT 1 /*  'x'  */", false},
		{"SELECT $1", "SELECT  title ", false},
	} {
		t.Run(test.wire, func(t *testing.T) {
			cache := NewHTTPExchangeCache(8, time.Minute)
			captureSimpleQuery(t, cache, traceID, 54101, test.wire, "value")
			_, ok := cache.ConsumeDatabase(traceID, test.span, "SELECT", "")
			assert.Equal(t, test.match, ok)
		})
	}
}

func TestPGXSimpleAndExtendedQueryOrder(t *testing.T) {
	const query = "SELECT title FROM catalog_items WHERE id = $1"
	const wire = "SELECT title FROM catalog_items WHERE id =  '3' "
	traceID := [16]byte{1}
	for _, tc := range []struct {
		name          string
		port          uint16
		extendedFirst bool
	}{
		{"same connection", 54101, false},
		{"no port hint", 0, false},
		{"other connection", 54102, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := NewHTTPExchangeCache(8, time.Minute)
			extended := CapturedDatabaseExchange{ClientPort: 54101, SQL: query, Parameters: []any{4}}
			if tc.extendedFirst {
				cache.RecordDatabase(traceID, extended)
			}
			captureSimpleQuery(t, cache, traceID, int(tc.port), wire, "Travel Package 3")
			if !tc.extendedFirst {
				cache.RecordDatabase(traceID, extended)
			}
			first, ok := cache.ConsumeDatabaseForConn(traceID, tc.port, query, "SELECT", "catalog_items")
			require.True(t, ok)
			require.Equal(t, wire, first.SQL)
			second, ok := cache.ConsumeDatabaseForConn(traceID, 54101, query, "SELECT", "catalog_items")
			require.True(t, ok)
			require.Equal(t, query, second.SQL)
		})
	}
}
