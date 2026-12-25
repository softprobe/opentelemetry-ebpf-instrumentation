// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/softprobe"
)

func softprobeYAML(body string) string {
	return "file_format: \"1.0\"\nextensions:\n  obi:\n    version: \"2.0\"\n    softprobe:\n" + body
}

func TestSoftprobeV2DefaultsAndRoundTrip(t *testing.T) {
	_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML("      enabled: true\n      app_id: travel-ota\n      backend_url: http://127.0.0.1:18090\n")))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)

	want := softprobe.DefaultConfig()
	want.Enabled = true
	want.AppID = "travel-ota"
	want.BackendURL = "http://127.0.0.1:18090"
	require.Equal(t, want, cfg.Softprobe)
	require.True(t, cfg.Softprobe.ExcludeErrorResponses)
	require.Equal(t, 262144, cfg.Softprobe.MaxBodyBytes)
	require.Equal(t, softprobe.DefaultFlushTimeout, cfg.Softprobe.FlushTimeout)
	require.Equal(t, softprobe.DefaultOutputFormat, cfg.Softprobe.OutputFormat)
	require.Equal(t, softprobe.DefaultUnknownProtocolPolicy, cfg.Softprobe.UnknownProtocolPolicy)
	require.Nil(t, cfg.Softprobe.ExcludedPorts)
	require.Equal(t, softprobe.DefaultHTTPStreamIdleTimeout, cfg.Softprobe.HTTPStreamIdleTimeout)
	require.Equal(t, softprobe.DefaultTLSInterceptConfig(), cfg.Softprobe.TLSIntercept)
	require.Equal(t, softprobe.DefaultPreflightMode, cfg.Softprobe.PreflightMode)
	require.Equal(t, softprobe.DefaultPanicFuseConfig(), cfg.Softprobe.PanicFuse)

	cfg.Softprobe.VectorLogsURL = "http://vector:8686/logs"
	cfg.Softprobe.IngestionKey = "spk_test_roundtrip_123"
	cfg.Softprobe.Env = "staging"
	cfg.Softprobe.RecordRate = 0.5
	cfg.Softprobe.ExcludeErrorResponses = false
	cfg.Softprobe.IngressProxyPort = 18081
	cfg.Softprobe.EgressProxyPort = 18082
	cfg.Softprobe.MaxBodyBytes = 524288
	cfg.Softprobe.RecordTimer = 5 * time.Second
	cfg.Softprobe.FlushTimeout = 15 * time.Second
	cfg.Softprobe.OutputDir = "./cases"
	cfg.Softprobe.OutputFormat = softprobe.OutputFormatJSON
	cfg.Softprobe.UnknownProtocolPolicy = softprobe.UnknownProtocolLog
	cfg.Softprobe.ExcludedPorts = []int{33060, 6379}
	cfg.Softprobe.HTTPStreamIdleTimeout = 45 * time.Second
	cfg.Softprobe.TLSIntercept = softprobe.TLSInterceptConfig{
		Mode:             softprobe.TLSInterceptModeAll,
		Hosts:            []string{"api.example.com", "*.svc.example.com"},
		Ports:            []int{443, 8443},
		PassthroughHosts: []string{"pay.example.com"},
		CACertFile:       "/etc/softprobe/ca.pem",
		CAKeyFile:        "/etc/softprobe/ca-key.pem",
	}
	cfg.Softprobe.PreflightMode = softprobe.PreflightModeStrict
	cfg.Softprobe.PanicFuse = softprobe.PanicFuseConfig{
		Threshold:   3,
		Window:      5 * time.Second,
		Cooldown:    2 * time.Minute,
		ProbeWindow: 15 * time.Second,
	}

	_, exported := RuntimeToV2(cfg)
	require.NotNil(t, exported.Softprobe)
	require.Equal(t, schema.Duration(5*time.Second), exported.Softprobe.RecordTimer)
	require.Equal(t, schema.Duration(15*time.Second), exported.Softprobe.FlushTimeout)
	require.Equal(t, []int{33060, 6379}, exported.Softprobe.ExcludedPorts)
	require.Equal(t, schema.Duration(45*time.Second), exported.Softprobe.HTTPStreamIdleTimeout)
	require.NotNil(t, exported.Softprobe.TLSIntercept)
	require.Equal(t, softprobe.TLSInterceptModeAll, exported.Softprobe.TLSIntercept.Mode)
	require.Equal(t, []int{443, 8443}, exported.Softprobe.TLSIntercept.Ports)
	require.Equal(t, []string{"pay.example.com"}, exported.Softprobe.TLSIntercept.PassthroughHosts)
	require.Equal(t, softprobe.PreflightModeStrict, exported.Softprobe.PreflightMode)
	require.NotNil(t, exported.Softprobe.PanicFuse)
	require.Equal(t, 3, exported.Softprobe.PanicFuse.Threshold)
	require.Equal(t, schema.Duration(5*time.Second), exported.Softprobe.PanicFuse.Window)
	require.Equal(t, schema.Duration(2*time.Minute), exported.Softprobe.PanicFuse.Cooldown)
	require.Equal(t, schema.Duration(15*time.Second), exported.Softprobe.PanicFuse.ProbeWindow)
	roundTrip, err := V2ToRuntime(exported)
	require.NoError(t, err)
	require.Equal(t, cfg.Softprobe, roundTrip.Softprobe)
}

func TestSoftprobeV2RecordRateClamp(t *testing.T) {
	_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML("      enabled: true\n      record_rate: 1.5\n")))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, 1.0, cfg.Softprobe.RecordRate)
}

func TestSoftprobeV2DefaultOmittedOnExport(t *testing.T) {
	cfg := obi.DefaultConfig
	_, exported := RuntimeToV2(&cfg)
	require.Nil(t, exported.Softprobe)

	restored, err := V2ToRuntime(exported)
	require.NoError(t, err)
	require.Equal(t, softprobe.DefaultConfig(), restored.Softprobe)
}

func TestSoftprobeV2Validation(t *testing.T) {
	for _, field := range []string{
		"record_rate: -1",
		"ingress_proxy_port: 65536",
		"ingress_proxy_port: -1",
		"egress_proxy_port: 65536",
		"max_body_bytes: -5",
		"backend_url: ftp://invalid.example.com",
		"vector_logs_url: ://bad-url",
		"exclude_error_responses: null",
		"record_timer: -1s",
		"flush_timeout: -1s",
		"output_format: toml",
		"unknown_protocol_policy: drop",
		"excluded_ports: [0]",
		"excluded_ports: [65536]",
		"http_stream_idle_timeout: -1s",
		"tls_intercept: {mode: drop}",
		"tls_intercept: {ports: [0]}",
		"tls_intercept: {hosts: [\"*.bad*host\"]}",
		"tls_intercept: {ca_cert_file: /tmp/ca.pem}",
		"preflight_mode: off",
		"panic_fuse: {threshold: -1, window: 10s, probe_window: 30s}",
		"panic_fuse: {threshold: 5, window: -1s, probe_window: 30s}",
		"panic_fuse: {threshold: 5, window: 10s, cooldown: -1s, probe_window: 30s}",
	} {
		t.Run(field, func(t *testing.T) {
			body := "      enabled: true\n      " + field + "\n"
			_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML(body)))
			require.NoError(t, err)
			_, err = V2ToRuntime(ext)
			require.Error(t, err)
			require.Contains(t, err.Error(), "softprobe")
		})
	}
}

func TestDisabledSoftprobeV2SkipsRuntimeValidation(t *testing.T) {
	_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML("      enabled: false\n      max_body_bytes: 0\n")))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.False(t, cfg.Softprobe.Enabled)
}

func TestSoftprobeV2LocalRecordingOptions(t *testing.T) {
	_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML(`
      enabled: true
      app_id: travel-ota
      record_timer: 5s
      flush_timeout: 12s
      output_dir: ./cases
      output_format: JSON
      unknown_protocol_policy: LOG
      excluded_ports: [9000, 9001, 9000]
`)))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, 5*time.Second, cfg.Softprobe.RecordTimer)
	require.Equal(t, 12*time.Second, cfg.Softprobe.FlushTimeout)
	require.Equal(t, "./cases", cfg.Softprobe.OutputDir)
	require.Equal(t, softprobe.OutputFormatJSON, cfg.Softprobe.OutputFormat)
	require.Equal(t, softprobe.UnknownProtocolLog, cfg.Softprobe.UnknownProtocolPolicy)
	require.Equal(t, []int{9000, 9001, 9000}, cfg.Softprobe.ExcludedPorts)
}

func TestSoftprobeV2IngestionKeyEnvFallback(t *testing.T) {
	t.Setenv(softprobe.EnvIngestionKey, "spk_env_fallback_456")
	_, ext, err := schema.ParseStandaloneYAML([]byte(softprobeYAML("      enabled: true\n      app_id: travel-ota\n")))
	require.NoError(t, err)
	cfg, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, "spk_env_fallback_456", cfg.Softprobe.IngestionKey)
}
