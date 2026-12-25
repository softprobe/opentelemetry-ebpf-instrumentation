// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package schema // import "go.opentelemetry.io/obi/internal/config/schema"

type Softprobe struct {
	Enabled               bool          `yaml:"enabled"`
	AppID                 string        `yaml:"app_id"`
	BackendURL            string        `yaml:"backend_url"`
	VectorLogsURL         string        `yaml:"vector_logs_url"`
	IngestionKey          string        `yaml:"ingestion_key"`
	Env                   string        `yaml:"env"`
	RecordRate            float64       `yaml:"record_rate"`
	ExcludeErrorResponses *bool         `yaml:"exclude_error_responses,omitempty"`
	IngressProxyPort      int           `yaml:"ingress_proxy_port"`
	EgressProxyPort       int           `yaml:"egress_proxy_port"`
	MaxBodyBytes          int           `yaml:"max_body_bytes"`
	RecordTimer           Duration      `yaml:"record_timer"`
	FlushTimeout          Duration      `yaml:"flush_timeout"`
	OutputDir             string        `yaml:"output_dir"`
	OutputFormat          string        `yaml:"output_format"`
	UnknownProtocolPolicy string        `yaml:"unknown_protocol_policy"`
	ExcludedPorts         []int         `yaml:"excluded_ports"`
	HTTPStreamIdleTimeout Duration      `yaml:"http_stream_idle_timeout"`
	TLSIntercept          *TLSIntercept `yaml:"tls_intercept,omitempty"`
	PreflightMode         string        `yaml:"preflight_mode"`
	PanicFuse             *PanicFuse    `yaml:"panic_fuse,omitempty"`
}

type PanicFuse struct {
	Threshold   int      `yaml:"threshold"`
	Window      Duration `yaml:"window"`
	Cooldown    Duration `yaml:"cooldown"`
	ProbeWindow Duration `yaml:"probe_window"`
}

type TLSIntercept struct {
	Mode             string   `yaml:"mode"`
	Hosts            []string `yaml:"hosts,omitempty"`
	Ports            []int    `yaml:"ports,omitempty"`
	PassthroughHosts []string `yaml:"passthrough_hosts,omitempty"`
	CACertFile       string   `yaml:"ca_cert_file,omitempty"`
	CAKeyFile        string   `yaml:"ca_key_file,omitempty"`
}
