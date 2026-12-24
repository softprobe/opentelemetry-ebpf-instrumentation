// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPostgresColdReplayParameterDescription(t *testing.T) {
	const cookie = 91
	traceID := [16]byte{1}
	registry := NewReplayRegistry(1, time.Minute)
	registry.Register(traceID, ReplaySession{TraceID: traceID, Mode: ModeReplay})
	tracker := NewWriteContextTracker(8, time.Minute)
	handler := NewPostgresProtocolHandler(Config{}, registry, tracker, nil)

	client, server := net.Pipe()
	defer client.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	conn := &simulatedBPFWriteConn{
		Conn: client, sockCookie: cookie, tracker: tracker,
		offset: new(atomic.Uint64), currentTrace: new(atomic.Pointer[[16]byte]),
	}
	conn.currentTrace.Store(&traceID)
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		cc := NewCountingConn(server)
		done <- handler.HandleConnection(t.Context(), OutgoingConnectionContext{
			ClientConn: cc, BufReader: bufio.NewReader(cc), SockCookie: cookie,
		})
	}()

	_, err := conn.Write(buildPGStartupFrame("catalog", "postgres"))
	require.NoError(t, err)
	readPGUntilReadyForQuery(t, conn)

	for _, tc := range []struct {
		name        string
		sql         string
		given, want []uint32
	}{
		{"stmtcache_unspecified", "SELECT id FROM catalog_items WHERE id = $1", nil, []uint32{0}},
		{"stmtcache_partial", "SELECT id FROM catalog_items WHERE id = $1 AND code = $2 AND in_stock = $3", []uint32{0, pgOIDText}, []uint32{0, pgOIDText, 0}},
		{"__asyncpg_stmt_1__", "SELECT title FROM catalog_items WHERE code = $1", nil, []uint32{pgOIDText}},
		{"ordinary", "SELECT id FROM catalog_items WHERE id = $1 AND code = $2", []uint32{pgOIDInt8, 0}, []uint32{pgOIDInt8, pgOIDText}},
		{"explicit", "SELECT id FROM catalog_items WHERE id = $1", []uint32{pgOIDInt8}, []uint32{pgOIDInt8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var batch bytes.Buffer
			batch.Write(buildPGParseFrame(tc.name, tc.sql, tc.given))
			batch.Write(buildPGDescribeFrame('S', tc.name))
			batch.Write(buildPGSyncFrame())
			_, err := conn.Write(batch.Bytes())
			require.NoError(t, err)
			reply := bytes.NewReader(readPGUntilReadyForQuery(t, conn))
			msg, _, _, err := readPostgresFrame(reply)
			require.NoError(t, err)
			require.Equal(t, byte('1'), msg)
			msg, payload, _, err := readPostgresFrame(reply)
			require.NoError(t, err)
			require.Equal(t, byte('t'), msg)
			require.Equal(t, tc.want, parsePostgresParamDesc(payload))
		})
	}
	require.NoError(t, client.Close())
	require.NoError(t, <-done)
	require.Zero(t, handler.Stats().UpstreamDials.Load())
}
