// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpMockerJSONSinglePassMatchesEncodingJSON(t *testing.T) {
	seq := 3
	useMock := true
	mockers := []*SpMocker{
		{
			ID:                "m1",
			CategoryType:      CategoryServlet,
			AppID:             "app",
			TraceID:           "trace",
			SpanID:            "span",
			ParentSpanID:      "parent",
			SegmentID:         "segment",
			SpanKind:          SpanKindServer,
			OperationName:     "/users",
			RecordVersion:     defaultRecordVersion,
			RecordEnvironment: 1,
			CreationTime:      123,
			Tags:              map[string]string{"env": "prod", "quote": `"v"`},
			UseMock:           &useMock,
			Seq:               &seq,
			TargetRequest:     &Target{Body: "req", Attributes: map[string]any{"k": "v"}},
			TargetResponse:    &Target{Body: "resp", Type: JavaStringType},
		},
		{
			CategoryType:   CategoryHTTPClient,
			OperationName:  "/api",
			TargetRequest:  &Target{Body: "body", Attributes: map[string]any{"HttpMethod": "GET"}},
			TargetResponse: nil,
		},
		{
			CategoryType:   CategoryDatabase,
			OperationName:  "query",
			TargetRequest:  &Target{},
			TargetResponse: &Target{},
		},
		{
			CategoryType:  CategoryRedis,
			OperationName: "GET",
		},
	}
	for i, m := range mockers {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			legacy, err := json.Marshal(m)
			require.NoError(t, err)
			data, err := BuildOTLPSpanAttributeData(m)
			require.NoError(t, err)
			assert.JSONEq(t, string(legacy), data.Mocker)
			assert.Equal(t, string(legacy), data.Mocker)

			legacyAttrs, err := BuildOTLPSpanAttributes(m)
			require.NoError(t, err)
			assert.Equal(t, legacyAttrs[OTLPAttrAppID], data.AppID)
			assert.Equal(t, legacyAttrs[OTLPAttrCategoryType], data.CategoryType)
			assert.Equal(t, legacyAttrs[OTLPAttrMocker], data.Mocker)
			assert.Equal(t, legacyAttrs[OTLPAttrTargetRequestJSON], data.TargetRequestJSON)
			assert.Equal(t, legacyAttrs[OTLPAttrTargetResponseJSON], data.TargetResponseJSON)
			if legacyAttrs[OTLPAttrTagsJSON] != nil {
				assert.Equal(t, legacyAttrs[OTLPAttrTagsJSON], data.TagsJSON)
			}
		})
	}
}

func TestReplayRegistryHasEntriesTracksLifecycle(t *testing.T) {
	reg := NewReplayRegistry(2, 30*time.Millisecond)
	require.False(t, reg.HasEntries())
	id1, id2, id3 := [16]byte{1}, [16]byte{2}, [16]byte{3}
	reg.Register(id1, ReplaySession{ReplayID: "r1"})
	reg.Register(id2, ReplaySession{ReplayID: "r2"})
	assert.True(t, reg.HasEntries())
	assert.Equal(t, 2, reg.Len())

	// Capacity eviction removes the oldest entry.
	reg.Register(id3, ReplaySession{ReplayID: "r3"})
	require.Eventually(t, func() bool {
		_, ok1 := reg.Lookup(id1)
		return !ok1 && reg.HasEntries()
	}, time.Second, 5*time.Millisecond)
	assert.Equal(t, 2, int(reg.active.Load()))

	reg.Delete(id2)
	reg.Delete(id3)
	assert.False(t, reg.HasEntries())
	assert.Zero(t, reg.Len())

	reg.Register(id1, ReplaySession{ReplayID: "r-ttl"})
	assert.True(t, reg.HasEntries())
	require.Eventually(t, func() bool {
		return !reg.HasEntries() && reg.Len() == 0
	}, time.Second, 5*time.Millisecond)
}

func TestReplayRegistryHasEntriesConcurrent(t *testing.T) {
	reg := NewReplayRegistry(64, time.Minute)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 50 {
				id := [16]byte{byte(g), byte(i)}
				reg.Register(id, ReplaySession{ReplayID: fmt.Sprint(g, i)})
				_ = reg.HasEntries()
				_, _ = reg.Lookup(id)
				reg.Delete(id)
			}
		}(g)
	}
	wg.Wait()
	require.Eventually(t, func() bool { return !reg.HasEntries() && reg.Len() == 0 }, time.Second, 5*time.Millisecond)
}

func TestWriteContextTrackerIdentityLookupMatchesFullLookup(t *testing.T) {
	tracker := NewWriteContextTracker(64, time.Minute)
	const cookie = uint64(4242)
	traceA := [16]byte{0xAA}
	traceB := [16]byte{0xBB}
	spanA := [8]byte{0x01}
	spanB := [8]byte{0x02}
	tracker.RecordWrite(SocketWriteContext{
		SockCookie: cookie, ByteOffset: 100, PayloadLen: 50,
		TraceID: traceB, ServerSpanID: spanB, Metadata: map[string]string{"k": "v"},
	})
	tracker.RecordWrite(SocketWriteContext{
		SockCookie: cookie, ByteOffset: 0, PayloadLen: 50,
		TraceID: traceA, ServerSpanID: spanA,
	})
	// Out-of-order write must keep ring sorted.
	require.Eventually(t, func() bool {
		id, ok := tracker.LookupIdentityAtOffset(cookie, 110)
		return ok && id.TraceID == traceB
	}, time.Second, time.Millisecond)

	for _, span := range [][2]uint64{{0, 20}, {20, 60}, {60, 120}, {100, 130}, {130, 160}, {500, 600}} {
		full, okFull := tracker.LookupInRange(cookie, span[0], span[1])
		id, okID := tracker.LookupIdentityInRange(cookie, span[0], span[1])
		require.Equal(t, okFull, okID)
		if okFull {
			assert.Equal(t, full.TraceID, id.TraceID)
			assert.Equal(t, full.ServerSpanID, id.ServerSpanID)
			assert.Equal(t, full.ByteOffset, id.ByteOffset)
			assert.Equal(t, full.PayloadLen, id.PayloadLen)
		}
	}
}
