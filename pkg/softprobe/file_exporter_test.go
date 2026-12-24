// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestFileExporterWritesYAMLTestSet(t *testing.T) {
	dir := t.TempDir()
	exp := NewFileExporter(dir, "", WithFileFlushInterval(5*time.Millisecond))
	require.NotNil(t, exp)

	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	meta := sampleSpanMeta()
	meta.TraceID = traceID

	servlet := BuildServletMocker(meta, ServletExchange{
		Method:        http.MethodPost,
		RequestPath:   "/api/flights/search",
		OperationName: "/api/flights/search",
		QueryString:   "currency=USD",
	})
	servlet.SpanID = "1111111111111111"
	servlet.StartTimeNanos = 300

	db, err := BuildDatabaseMocker(meta, DatabaseExchange{
		DBName:     "demo",
		SQL:        "SELECT name FROM users WHERE id = ?",
		Parameters: []any{"1"},
		Result:     &DatabaseResult{Rows: [][]any{{"alice"}}},
	})
	require.NoError(t, err)
	db.SpanID = "2222222222222222"
	db.StartTimeNanos = 100

	client, err := BuildHTTPClientMocker(meta, HTTPClientExchange{
		Method:        http.MethodGet,
		OperationName: "/api/user/1",
		Response: &HTTPResponseWrapper{
			Status: http.StatusOK,
			Body:   `{"name":"alice"}`,
		},
	})
	require.NoError(t, err)
	client.SpanID = "3333333333333333"
	client.StartTimeNanos = 200

	assert.True(t, exp.Enqueue(db))
	assert.True(t, exp.Enqueue(servlet))
	assert.True(t, exp.Enqueue(client))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, exp.Close(ctx))
	assert.False(t, exp.Enqueue(db))

	testSetDir := filepath.Join(dir, "test-set-"+traceID)
	entryPath := filepath.Join(testSetDir, "tests", "api-flights-search-1.yaml")
	entryData, err := os.ReadFile(entryPath)
	require.NoError(t, err)
	var entry SpMocker
	require.NoError(t, yaml.Unmarshal(entryData, &entry))
	assert.Equal(t, CategoryServlet.Name, entry.CategoryType.Name)
	assert.Equal(t, "/api/flights/search", entry.OperationName)
	assert.Equal(t, traceID, entry.TraceID)

	mocksData, err := os.ReadFile(filepath.Join(testSetDir, "mocks.yaml"))
	require.NoError(t, err)
	var mocks []SpMocker
	require.NoError(t, yaml.Unmarshal(mocksData, &mocks))
	require.Len(t, mocks, 2)
	assert.Equal(t, CategoryDatabase.Name, mocks[0].CategoryType.Name)
	assert.Equal(t, CategoryHTTPClient.Name, mocks[1].CategoryType.Name)
	assert.Equal(t, int64(100), mocks[0].StartTimeNanos)
	assert.Equal(t, int64(200), mocks[1].StartTimeNanos)
}

func TestFileExporterWritesJSONTestSetIdempotently(t *testing.T) {
	dir := t.TempDir()
	const traceID = "a1b2c3d4e5f6789012345678abcdef01"
	meta := sampleSpanMeta()
	meta.TraceID = traceID
	servlet := BuildServletMocker(meta, ServletExchange{
		Method:        http.MethodGet,
		RequestPath:   "/user/1",
		OperationName: "/user/1",
		StatusCode:    http.StatusOK,
		ResponseBody:  `{"id":"1"}`,
	})
	servlet.SpanID = "1111111111111111"

	writeOnce := func() []byte {
		exp := NewFileExporter(dir, OutputFormatJSON, WithFileFlushInterval(time.Hour))
		require.NotNil(t, exp)
		require.True(t, exp.Enqueue(servlet))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		require.NoError(t, exp.Close(ctx))
		data, err := os.ReadFile(filepath.Join(dir, "test-set-"+traceID, "tests", "user-1-1.json"))
		require.NoError(t, err)
		return data
	}

	first := writeOnce()
	second := writeOnce()
	assert.Equal(t, first, second)

	var decoded SpMocker
	require.NoError(t, json.Unmarshal(first, &decoded))
	assert.Equal(t, CategoryServlet.Name, decoded.CategoryType.Name)
	assert.Equal(t, "/user/1", decoded.OperationName)
	assert.Equal(t, `{"id":"1"}`, decoded.TargetResponse.Body)
	_, err := os.Stat(filepath.Join(dir, "test-set-"+traceID, "mocks.json"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestSpanEnricherExportsRecordedMockersToFiles(t *testing.T) {
	dir := t.TempDir()
	enricher := NewSpanEnricher(Config{
		Enabled:      true,
		AppID:        "travel-ota",
		RecordRate:   1.0,
		OutputDir:    dir,
		OutputFormat: OutputFormatYAML,
	}, nil)

	traceID := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	rootSpanID := [8]byte{1, 1, 1, 1, 1, 1, 1, 1}
	dbSpanID := [8]byte{2, 2, 2, 2, 2, 2, 2, 2}
	nowNano := time.Unix(1730000000, 0).UnixNano()

	servletSpan := &request.Span{
		Type:    request.EventTypeHTTP,
		Method:  http.MethodGet,
		Path:    "/user/1",
		Status:  http.StatusOK,
		TraceID: trace.TraceID(traceID),
		SpanID:  trace.SpanID(rootSpanID),
		Softprobe: &request.SoftprobeCapture{
			ResponseBody: []byte(`{"name":"alice"}`),
		},
	}
	require.NotNil(t, enricher.EnrichSpan(servletSpan, traceID, rootSpanID, nowNano, nowNano+1_000_000).Mocker)

	dbSpan := &request.Span{
		Type:         request.EventTypeSQLClient,
		DBNamespace:  "demo",
		Statement:    "SELECT name FROM users WHERE id = ?",
		TraceID:      trace.TraceID(traceID),
		SpanID:       trace.SpanID(dbSpanID),
		ParentSpanID: trace.SpanID(rootSpanID),
	}
	require.NotNil(t, enricher.EnrichSpan(dbSpan, traceID, dbSpanID, nowNano+2_000_000, nowNano+3_000_000).Mocker)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, enricher.Close(ctx))

	traceHex := FormatTraceIDHex(traceID)
	entryData, err := os.ReadFile(filepath.Join(dir, "test-set-"+traceHex, "tests", "user-1-1.yaml"))
	require.NoError(t, err)
	var entry SpMocker
	require.NoError(t, yaml.Unmarshal(entryData, &entry))
	assert.Equal(t, CategoryServlet.Name, entry.CategoryType.Name)
	assert.Equal(t, `{"name":"alice"}`, entry.TargetResponse.Body)

	mocksData, err := os.ReadFile(filepath.Join(dir, "test-set-"+traceHex, "mocks.yaml"))
	require.NoError(t, err)
	var mocks []SpMocker
	require.NoError(t, yaml.Unmarshal(mocksData, &mocks))
	require.Len(t, mocks, 1)
	assert.Equal(t, CategoryDatabase.Name, mocks[0].CategoryType.Name)
	assert.Equal(t, "demo", mocks[0].TargetRequest.AttributeString(AttrDBName))
}

func TestFileExporterSanitizesFileComponents(t *testing.T) {
	assert.Equal(t, "api-v1-users", sanitizeFileComponent("/api/v1/users/"))
	assert.Equal(t, "user-1", sanitizeFileComponent("user/1"))
	assert.Empty(t, sanitizeFileComponent(" / "))
}

func TestFileExporterRequiresDirectoryAndTraceID(t *testing.T) {
	assert.Nil(t, NewFileExporter("", OutputFormatYAML))
	exp := NewFileExporter(t.TempDir(), OutputFormatYAML)
	require.NotNil(t, exp)
	assert.False(t, exp.Enqueue(nil))
	assert.False(t, exp.Enqueue(&SpMocker{}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, exp.Close(ctx))
}
