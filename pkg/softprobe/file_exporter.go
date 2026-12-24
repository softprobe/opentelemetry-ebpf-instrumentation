// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	defaultFileQueueSize     = 4096
	defaultFileFlushInterval = 250 * time.Millisecond
	testSetDirPrefix         = "test-set-"
	testsSubdir              = "tests"
	mocksBaseName            = "mocks"
	maxFileComponentLen      = 80
)

type FileExporterOption func(*FileExporter)

func WithFileFlushInterval(d time.Duration) FileExporterOption {
	return func(f *FileExporter) {
		if d > 0 {
			f.flushInterval = d
		}
	}
}

func WithFileQueueSize(size int) FileExporterOption {
	return func(f *FileExporter) {
		if size > 0 {
			f.queueSize = size
		}
	}
}

var mockersDroppedTotal atomic.Uint64

type FileExporter struct {
	dir           string
	format        string
	ch            chan *SpMocker
	queueSize     int
	flushInterval time.Duration
	dropped       atomic.Uint64
	log           *slog.Logger

	mu      sync.RWMutex
	closed  bool
	pending atomic.Int64
	done    chan struct{}
}

type exportedTrace struct {
	id      string
	entries []*SpMocker
	mocks   []*SpMocker
	pending int
}

func NewFileExporter(dir, format string, opts ...FileExporterOption) *FileExporter {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	format = NormalizeOutputFormat(format)
	if format != OutputFormatJSON {
		format = OutputFormatYAML
	}
	f := &FileExporter{
		dir:           dir,
		format:        format,
		queueSize:     defaultFileQueueSize,
		flushInterval: defaultFileFlushInterval,
		log:           slog.With("component", "softprobe.FileExporter"),
		done:          make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	f.ch = make(chan *SpMocker, f.queueSize)
	go f.run()
	return f
}

func (f *FileExporter) Enqueue(m *SpMocker) bool {
	if f == nil || m == nil || strings.TrimSpace(m.TraceID) == "" {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		f.recordDrop()
		return false
	}
	f.pending.Add(1)
	select {
	case f.ch <- m:
		return true
	default:
		f.pending.Add(-1)
		f.recordDrop()
		return false
	}
}

func (f *FileExporter) recordDrop() {
	f.dropped.Add(1)
	total := mockersDroppedTotal.Add(1)
	if total == 1 {
		f.log.Warn("softprobe test-set queue is full or closed; dropping mockers")
	}
}

func (f *FileExporter) Dropped() uint64 {
	if f == nil {
		return 0
	}
	return f.dropped.Load()
}

func (f *FileExporter) Drain(ctx context.Context) (int, error) {
	if f == nil {
		return 0, nil
	}
	f.closeInput()
	select {
	case <-f.done:
		remaining := int(f.pending.Load())
		if remaining > 0 {
			return remaining, fmt.Errorf("file exporter left %d mockers unwritten", remaining)
		}
		return 0, nil
	case <-ctx.Done():
		return int(f.pending.Load()), ctx.Err()
	}
}

func (f *FileExporter) Close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	_, err := f.Drain(ctx)
	return err
}

func (f *FileExporter) closeInput() {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.ch)
	}
	f.mu.Unlock()
}

func (f *FileExporter) run() {
	defer close(f.done)
	defer func() {
		if recovered := recover(); recovered != nil {
			logRecoveredPanic(f.log, "file-exporter", recovered)
		}
	}()

	ticker := time.NewTicker(f.flushInterval)
	defer ticker.Stop()

	traces := make(map[string]*exportedTrace)
	dirty := make(map[string]struct{})
	for {
		select {
		case m, ok := <-f.ch:
			if !ok {
				f.flush(traces, dirty)
				return
			}
			recordExportedMocker(traces, dirty, m)
		case <-ticker.C:
			f.flush(traces, dirty)
		}
	}
}

func recordExportedMocker(traces map[string]*exportedTrace, dirty map[string]struct{}, m *SpMocker) {
	traceID := strings.TrimSpace(m.TraceID)
	tr := traces[traceID]
	if tr == nil {
		tr = &exportedTrace{id: traceID}
		traces[traceID] = tr
	}
	if m.CategoryType.EntryPoint {
		tr.entries = append(tr.entries, m)
	} else {
		tr.mocks = append(tr.mocks, m)
	}
	tr.pending++
	dirty[traceID] = struct{}{}
}

func (f *FileExporter) flush(traces map[string]*exportedTrace, dirty map[string]struct{}) {
	if len(dirty) == 0 {
		return
	}
	for _, id := range slices.Sorted(maps.Keys(dirty)) {
		tr := traces[id]
		if tr == nil {
			delete(dirty, id)
			continue
		}
		if err := f.writeTrace(tr); err != nil {
			f.log.Warn("failed writing softprobe test set", "trace_id", id, "error", err)
			continue
		}
		if tr.pending > 0 {
			f.pending.Add(-int64(tr.pending))
			tr.pending = 0
		}
		delete(dirty, id)
	}
}

func (f *FileExporter) writeTrace(tr *exportedTrace) error {
	traceComponent := sanitizeFileComponent(tr.id)
	if traceComponent == "" {
		traceComponent = "unknown"
	}
	testSetDir := filepath.Join(f.dir, testSetDirPrefix+traceComponent)
	testsDir := filepath.Join(testSetDir, testsSubdir)

	if len(tr.entries) > 0 {
		entries := slices.Clone(tr.entries)
		slices.SortFunc(entries, compareMocker)
		for i, m := range entries {
			entryName := sanitizeFileComponent(m.OperationName)
			if entryName == "" {
				entryName = "entry"
			}
			data, err := f.marshalValue(m)
			if err != nil {
				return err
			}
			path := filepath.Join(testsDir, fmt.Sprintf("%s-%d.%s", entryName, i+1, f.format))
			if err := writeFileAtomic(path, data); err != nil {
				return err
			}
		}
	}

	if len(tr.mocks) == 0 {
		return nil
	}
	mocks := slices.Clone(tr.mocks)
	slices.SortFunc(mocks, compareMocker)
	data, err := f.marshalValue(mocks)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(testSetDir, mocksBaseName+"."+f.format), data)
}

func (f *FileExporter) marshalValue(value any) ([]byte, error) {
	if f.format == OutputFormatJSON {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	}
	jsonData, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	yamlData, err := yaml.JSONToYAML(jsonData)
	if err != nil {
		return nil, fmt.Errorf("converting test set to YAML: %w", err)
	}
	if len(yamlData) == 0 || yamlData[len(yamlData)-1] != '\n' {
		yamlData = append(yamlData, '\n')
	}
	return yamlData, nil
}

func compareMocker(a, b *SpMocker) int {
	if c := cmp.Compare(a.StartTimeNanos, b.StartTimeNanos); c != 0 {
		return c
	}
	if c := strings.Compare(a.SpanID, b.SpanID); c != 0 {
		return c
	}
	if c := strings.Compare(a.OperationName, b.OperationName); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

func sanitizeFileComponent(value string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.TrimSpace(value) {
		if isSafeFileRune(r) {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) > maxFileComponentLen {
		out = strings.Trim(out[:maxFileComponentLen], "-.")
	}
	return out
}

func isSafeFileRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z':
		return true
	case r >= 'A' && r <= 'Z':
		return true
	case r >= '0' && r <= '9':
		return true
	case r == '.', r == '_', r == '-':
		return true
	default:
		return false
	}
}

func writeFileAtomic(path string, data []byte, modes ...os.FileMode) error {
	perm := os.FileMode(0o644)
	if len(modes) > 0 {
		perm = modes[0]
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".softprobe-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
