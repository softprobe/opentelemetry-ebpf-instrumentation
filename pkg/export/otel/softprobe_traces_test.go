// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/softprobe"
)

func TestSoftprobeLocalOutputEnabled(t *testing.T) {
	require.False(t, softprobeLocalOutputEnabled(nil))
	require.False(t, softprobeLocalOutputEnabled(&global.ContextInfo{}))
	require.False(t, softprobeLocalOutputEnabled(&global.ContextInfo{
		SoftprobeConfig: softprobe.Config{Enabled: true},
	}))
	require.True(t, softprobeLocalOutputEnabled(&global.ContextInfo{
		SoftprobeConfig: softprobe.Config{Enabled: true, OutputDir: "./cases"},
	}))
	require.False(t, softprobeLocalOutputEnabled(&global.ContextInfo{
		SoftprobeConfig: softprobe.Config{Enabled: false, OutputDir: "./cases"},
	}))
}

func TestTracesReceiverShutdownTimeoutUsesSoftprobeFlushTimeout(t *testing.T) {
	tr := &tracesOTELReceiver{ctxInfo: &global.ContextInfo{
		SoftprobeConfig: softprobe.Config{
			Enabled:      true,
			FlushTimeout: 45 * time.Second,
		},
	}}
	require.Equal(t, 45*time.Second, tr.shutdownTimeout())

	tr.ctxInfo.SoftprobeConfig.FlushTimeout = time.Second
	require.Equal(t, defaultTraceShutdownTimeout, tr.shutdownTimeout())

	tr.ctxInfo.SoftprobeConfig.Enabled = false
	require.Equal(t, defaultTraceShutdownTimeout, tr.shutdownTimeout())
}
