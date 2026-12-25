// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

const (
	DefaultMaxBodyBytes          = 262144
	DefaultRecordRate            = 1.0
	DefaultExcludeErrorResponses = true
	DefaultIngressProxyPort      = 18088
	DefaultEgressProxyPort       = 18089
	DefaultFlushTimeout          = 30 * time.Second
	DefaultOutputFormat          = "yaml"
	OutputFormatYAML             = "yaml"
	OutputFormatJSON             = "json"
	DefaultUnknownProtocolPolicy = "passthrough"
	UnknownProtocolPassthrough   = "passthrough"
	UnknownProtocolLog           = "log"
	MaxExcludedPorts             = 1024
	EnvIngestionKey              = "SP_INGESTION_KEY"
	DefaultHTTPStreamIdleTimeout = 60 * time.Second
	DefaultTLSInterceptMode      = "allowlist"
	DefaultTLSInterceptPort      = 443
	PreflightModeWarn            = "warn"
	PreflightModeStrict          = "strict"
	DefaultPreflightMode         = PreflightModeWarn
	DefaultPanicFuseThreshold    = 5
	DefaultPanicFuseWindow       = 10 * time.Second
	DefaultPanicFuseCooldown     = time.Duration(0)
	DefaultPanicFuseProbeWindow  = 30 * time.Second
)

type PanicFuseConfig struct {
	Threshold   int
	Window      time.Duration
	Cooldown    time.Duration
	ProbeWindow time.Duration
}

func DefaultPanicFuseConfig() PanicFuseConfig {
	return PanicFuseConfig{
		Threshold:   DefaultPanicFuseThreshold,
		Window:      DefaultPanicFuseWindow,
		Cooldown:    DefaultPanicFuseCooldown,
		ProbeWindow: DefaultPanicFuseProbeWindow,
	}
}

func (c PanicFuseConfig) withDefaults() PanicFuseConfig {
	if c.Threshold == 0 {
		c.Threshold = DefaultPanicFuseThreshold
	}
	if c.Window == 0 {
		c.Window = DefaultPanicFuseWindow
	}
	if c.ProbeWindow == 0 {
		c.ProbeWindow = DefaultPanicFuseProbeWindow
	}
	return c
}

type TLSInterceptConfig struct {
	Mode             string
	Hosts            []string
	Ports            []int
	PassthroughHosts []string
	CACertFile       string
	CAKeyFile        string
}

func DefaultTLSInterceptConfig() TLSInterceptConfig {
	return TLSInterceptConfig{
		Mode:  DefaultTLSInterceptMode,
		Ports: []int{DefaultTLSInterceptPort},
	}
}

type Config struct {
	Enabled               bool
	AppID                 string
	BackendURL            string
	VectorLogsURL         string
	IngestionKey          string
	Env                   string
	RecordRate            float64
	ExcludeErrorResponses bool
	IngressProxyPort      int
	EgressProxyPort       int
	MaxBodyBytes          int
	RecordTimer           time.Duration
	FlushTimeout          time.Duration
	OutputDir             string
	OutputFormat          string
	UnknownProtocolPolicy string
	ExcludedPorts         []int
	HTTPStreamIdleTimeout time.Duration
	TLSIntercept          TLSInterceptConfig
	PreflightMode         string
	PanicFuse             PanicFuseConfig
}

func RecordRateExceedsOne(rate float64) bool {
	return !math.IsNaN(rate) && !math.IsInf(rate, 0) && rate > 1
}

func DefaultConfig() Config {
	return Config{
		RecordRate:            DefaultRecordRate,
		ExcludeErrorResponses: DefaultExcludeErrorResponses,
		MaxBodyBytes:          DefaultMaxBodyBytes,
		FlushTimeout:          DefaultFlushTimeout,
		OutputFormat:          DefaultOutputFormat,
		UnknownProtocolPolicy: DefaultUnknownProtocolPolicy,
		HTTPStreamIdleTimeout: DefaultHTTPStreamIdleTimeout,
		TLSIntercept:          DefaultTLSInterceptConfig(),
		PreflightMode:         DefaultPreflightMode,
		PanicFuse:             DefaultPanicFuseConfig(),
	}
}

func (c Config) WithDefaults() Config {
	if RecordRateExceedsOne(c.RecordRate) {
		c.RecordRate = DefaultRecordRate
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.FlushTimeout == 0 {
		c.FlushTimeout = DefaultFlushTimeout
	}
	c.OutputFormat = NormalizeOutputFormat(c.OutputFormat)
	if c.OutputFormat == "" {
		c.OutputFormat = DefaultOutputFormat
	}
	c.UnknownProtocolPolicy = strings.ToLower(strings.TrimSpace(c.UnknownProtocolPolicy))
	if c.UnknownProtocolPolicy == "" {
		c.UnknownProtocolPolicy = DefaultUnknownProtocolPolicy
	}
	if len(c.ExcludedPorts) == 0 {
		c.ExcludedPorts = nil
	} else {
		c.ExcludedPorts = slices.Clone(c.ExcludedPorts)
	}
	if c.HTTPStreamIdleTimeout == 0 {
		c.HTTPStreamIdleTimeout = DefaultHTTPStreamIdleTimeout
	}
	c.TLSIntercept = c.TLSIntercept.withDefaults()
	c.PreflightMode = strings.ToLower(strings.TrimSpace(c.PreflightMode))
	if c.PreflightMode == "" {
		c.PreflightMode = DefaultPreflightMode
	}
	c.PanicFuse = c.PanicFuse.withDefaults()
	if strings.TrimSpace(c.IngestionKey) == "" {
		c.IngestionKey = strings.TrimSpace(os.Getenv(EnvIngestionKey))
	} else {
		c.IngestionKey = strings.TrimSpace(c.IngestionKey)
	}
	return c
}

func (c TLSInterceptConfig) withDefaults() TLSInterceptConfig {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode == "" {
		c.Mode = DefaultTLSInterceptMode
	}
	if len(c.Hosts) == 0 {
		c.Hosts = nil
	} else {
		c.Hosts = slices.Clone(c.Hosts)
	}
	if len(c.PassthroughHosts) == 0 {
		c.PassthroughHosts = nil
	} else {
		c.PassthroughHosts = slices.Clone(c.PassthroughHosts)
	}
	if len(c.Ports) == 0 {
		c.Ports = []int{DefaultTLSInterceptPort}
	} else {
		c.Ports = slices.Clone(c.Ports)
	}
	c.CACertFile = strings.TrimSpace(c.CACertFile)
	c.CAKeyFile = strings.TrimSpace(c.CAKeyFile)
	return c
}

func NormalizeOutputFormat(format string) string {
	return strings.ToLower(strings.TrimSpace(format))
}

func (c Config) EffectiveFlushTimeout() time.Duration {
	if c.FlushTimeout > 0 {
		return c.FlushTimeout
	}
	return DefaultFlushTimeout
}

func FormatBearerAuthHeader(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		trimmed = strings.TrimSpace(trimmed[7:])
	}
	if trimmed == "" {
		return ""
	}
	return "Bearer " + trimmed
}

func (c Config) IsDefault() bool {
	return reflect.DeepEqual(c, DefaultConfig())
}

func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if math.IsNaN(c.RecordRate) || math.IsInf(c.RecordRate, 0) || c.RecordRate < 0 {
		return fmt.Errorf("softprobe record_rate must be a finite number greater than or equal to 0, got %v", c.RecordRate)
	}
	if c.MaxBodyBytes <= 0 {
		return fmt.Errorf("softprobe max_body_bytes must be positive, got %d", c.MaxBodyBytes)
	}
	if err := validateTCPPort("ingress_proxy_port", c.IngressProxyPort); err != nil {
		return err
	}
	if err := validateTCPPort("egress_proxy_port", c.EgressProxyPort); err != nil {
		return err
	}
	if c.IngressProxyPort > 0 && c.IngressProxyPort == c.EgressProxyPort {
		return fmt.Errorf("softprobe ingress_proxy_port and egress_proxy_port must differ when set, got %d", c.IngressProxyPort)
	}
	if err := validateHTTPURL("backend_url", c.BackendURL); err != nil {
		return err
	}
	if err := validateHTTPURL("vector_logs_url", c.VectorLogsURL); err != nil {
		return err
	}
	if c.RecordTimer < 0 {
		return fmt.Errorf("softprobe record_timer must not be negative, got %s", c.RecordTimer)
	}
	if c.FlushTimeout < 0 {
		return fmt.Errorf("softprobe flush_timeout must not be negative, got %s", c.FlushTimeout)
	}
	if err := validateOutputFormat(c.OutputFormat); err != nil {
		return err
	}
	if err := validateUnknownProtocolPolicy(c.UnknownProtocolPolicy); err != nil {
		return err
	}
	if err := validateExcludedPorts(c.ExcludedPorts); err != nil {
		return err
	}
	if c.HTTPStreamIdleTimeout < 0 {
		return fmt.Errorf("softprobe http_stream_idle_timeout must not be negative, got %s", c.HTTPStreamIdleTimeout)
	}
	if err := validateTLSIntercept(c.TLSIntercept.withDefaults()); err != nil {
		return err
	}
	switch c.PreflightMode {
	case "", PreflightModeWarn, PreflightModeStrict:
	default:
		return fmt.Errorf("softprobe preflight_mode must be %q or %q, got %q", PreflightModeWarn, PreflightModeStrict, c.PreflightMode)
	}
	if err := validatePanicFuse(c.PanicFuse.withDefaults()); err != nil {
		return err
	}
	return nil
}

func validatePanicFuse(cfg PanicFuseConfig) error {
	if cfg.Threshold < 1 {
		return fmt.Errorf("softprobe panic_fuse.threshold must be at least 1, got %d", cfg.Threshold)
	}
	if cfg.Window <= 0 {
		return fmt.Errorf("softprobe panic_fuse.window must be positive, got %s", cfg.Window)
	}
	if cfg.Cooldown < 0 {
		return fmt.Errorf("softprobe panic_fuse.cooldown must not be negative, got %s", cfg.Cooldown)
	}
	if cfg.ProbeWindow <= 0 {
		return fmt.Errorf("softprobe panic_fuse.probe_window must be positive, got %s", cfg.ProbeWindow)
	}
	return nil
}

func validateTLSIntercept(cfg TLSInterceptConfig) error {
	switch cfg.Mode {
	case TLSInterceptModeAllowlist, TLSInterceptModeAll:
	default:
		return fmt.Errorf("softprobe tls_intercept.mode must be %q or %q, got %q", "allowlist", "all", cfg.Mode)
	}
	for _, host := range cfg.Hosts {
		if _, err := parseHostPattern(host); err != nil {
			return fmt.Errorf("softprobe tls_intercept.hosts: %w", err)
		}
	}
	for _, host := range cfg.PassthroughHosts {
		if _, err := parseHostPattern(host); err != nil {
			return fmt.Errorf("softprobe tls_intercept.passthrough_hosts: %w", err)
		}
	}
	for _, port := range cfg.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("softprobe tls_intercept.ports entries must be between 1 and 65535, got %d", port)
		}
	}
	if (cfg.CACertFile == "") != (cfg.CAKeyFile == "") {
		return errors.New("softprobe tls_intercept.ca_cert_file and ca_key_file must be set together")
	}
	return nil
}

func validateExcludedPorts(ports []int) error {
	seen := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("softprobe excluded_ports entries must be between 1 and 65535, got %d", port)
		}
		seen[port] = struct{}{}
	}
	if len(seen) > MaxExcludedPorts {
		return fmt.Errorf("softprobe excluded_ports must contain at most %d unique ports, got %d", MaxExcludedPorts, len(seen))
	}
	return nil
}

func validateUnknownProtocolPolicy(policy string) error {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "", UnknownProtocolPassthrough, UnknownProtocolLog:
		return nil
	default:
		return fmt.Errorf("softprobe unknown_protocol_policy must be %q or %q, got %q", UnknownProtocolPassthrough, UnknownProtocolLog, policy)
	}
}

func validateOutputFormat(format string) error {
	switch NormalizeOutputFormat(format) {
	case "", OutputFormatYAML, OutputFormatJSON:
		return nil
	default:
		return fmt.Errorf("softprobe output_format must be %q or %q, got %q", OutputFormatYAML, OutputFormatJSON, format)
	}
}

func validateTCPPort(field string, port int) error {
	if port < 0 || port > 65535 {
		return fmt.Errorf("softprobe %s must be between 0 and 65535, got %d", field, port)
	}
	return nil
}

func validateHTTPURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("softprobe %s is invalid: %w", field, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("softprobe %s must use http or https scheme, got %q", field, parsed.Scheme)
	}
	if parsed.Host == "" {
		return errors.New("softprobe " + field + " must include a host")
	}
	return nil
}
