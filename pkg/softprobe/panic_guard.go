// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

const panicLogInterval = time.Second

var panicLogState = struct {
	mu   sync.Mutex
	last map[string]time.Time
}{
	last: make(map[string]time.Time),
}

func shouldLogPanic(component string) bool {
	now := time.Now()
	panicLogState.mu.Lock()
	defer panicLogState.mu.Unlock()
	if last, ok := panicLogState.last[component]; ok && now.Sub(last) < panicLogInterval {
		return false
	}
	panicLogState.last[component] = now
	return true
}

func logRecoveredPanic(log *slog.Logger, component string, recovered any, attrs ...any) {
	if !shouldLogPanic(component) {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	args := make([]any, 0, len(attrs)+6)
	args = append(args, "scope", component, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
	args = append(args, attrs...)
	log.Error("recovered panic in softprobe data plane", args...)
}

func recoverPanic(log *slog.Logger, component string, onPanic func(string), attrs ...any) {
	recovered := recover()
	if recovered == nil {
		return
	}
	if onPanic != nil {
		onPanic(component)
	}
	logRecoveredPanic(log, component, recovered, attrs...)
}
