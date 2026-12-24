// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

const (
	DefaultCACertPath    = "/tmp/sp-obi-ca.pem"
	defaultLeafCacheSize = 2048
	defaultLeafCacheTTL  = 24 * time.Hour
	leafCertLifetime     = 48 * time.Hour
	rootCALifetime       = 365 * 24 * time.Hour
)

var activeCAPEM atomic.Pointer[[]byte]

func SetActiveCAPEM(pemBytes []byte) {
	if len(pemBytes) == 0 {
		activeCAPEM.Store(nil)
		return
	}
	cp := slices.Clone(pemBytes)
	activeCAPEM.Store(&cp)
}

func ActiveCAPEM() []byte {
	ptr := activeCAPEM.Load()
	if ptr == nil {
		return nil
	}
	return slices.Clone(*ptr)
}

type EphemeralCA struct {
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caDER  []byte
	caPEM  []byte

	signMu sync.Mutex
	leaves *expirable.LRU[string, *tls.Certificate]
}

func NewEphemeralCA() (*EphemeralCA, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral CA key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling ephemeral CA public key: %w", err)
	}
	skiHash := sha256.Sum256(pubDER)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Softprobe OBI Ephemeral Root CA",
			Organization: []string{"Softprobe"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(rootCALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          skiHash[:20],
	}

	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("creating ephemeral CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parsing ephemeral CA certificate: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caDER,
	})

	return &EphemeralCA{
		caKey:  caKey,
		caCert: caCert,
		caDER:  caDER,
		caPEM:  caPEM,
		leaves: expirable.NewLRU[string, *tls.Certificate](defaultLeafCacheSize, nil, defaultLeafCacheTTL),
	}, nil
}

func LoadOrCreateCA(certFile, keyFile string) (*EphemeralCA, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("both CA certificate and key files are required")
	}
	certExists, err := fileExists(certFile)
	if err != nil {
		return nil, err
	}
	keyExists, err := fileExists(keyFile)
	if err != nil {
		return nil, err
	}
	if certExists != keyExists {
		if certExists {
			return nil, fmt.Errorf("CA key file %s is missing while certificate %s exists", keyFile, certFile)
		}
		return nil, fmt.Errorf("CA certificate file %s is missing while key %s exists", certFile, keyFile)
	}
	if certExists {
		return loadCAFromFiles(certFile, keyFile)
	}

	ca, err := NewEphemeralCA()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.caKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling CA private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certFile, ca.caPEM, 0o644); err != nil {
		_ = os.Remove(keyFile)
		return nil, err
	}
	return ca, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func loadCAFromFiles(certFile, keyFile string) (*EphemeralCA, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("reading CA certificate %s: %w", certFile, err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA certificate %s does not contain a PEM certificate", certFile)
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing CA certificate %s: %w", certFile, err)
	}
	if !caCert.IsCA || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("CA certificate %s is not a certificate authority", certFile)
	}
	now := time.Now()
	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
		return nil, fmt.Errorf("CA certificate %s is not valid at %s", certFile, now.Format(time.RFC3339))
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("reading CA private key %s: %w", keyFile, err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("CA key %s does not contain a PEM private key", keyFile)
	}
	var caKey *ecdsa.PrivateKey
	switch keyBlock.Type {
	case "PRIVATE KEY":
		parsed, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parsing CA private key %s: %w", keyFile, parseErr)
		}
		ecKey, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA private key %s must be an ECDSA key", keyFile)
		}
		caKey = ecKey
	case "EC PRIVATE KEY":
		parsed, parseErr := x509.ParseECPrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parsing CA private key %s: %w", keyFile, parseErr)
		}
		caKey = parsed
	default:
		return nil, fmt.Errorf("unsupported CA private key type %q in %s", keyBlock.Type, keyFile)
	}
	certPub, ok := caCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || certPub.X == nil || certPub.Y == nil || !certPub.Equal(&caKey.PublicKey) {
		return nil, fmt.Errorf("CA private key %s does not match certificate %s", keyFile, certFile)
	}

	return &EphemeralCA{
		caKey:  caKey,
		caCert: caCert,
		caDER:  caCert.Raw,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
		leaves: expirable.NewLRU[string, *tls.Certificate](defaultLeafCacheSize, nil, defaultLeafCacheTTL),
	}, nil
}

func (c *EphemeralCA) Fingerprint() string {
	if c == nil || len(c.caDER) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.caDER)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c *EphemeralCA) NotAfter() time.Time {
	if c == nil || c.caCert == nil {
		return time.Time{}
	}
	return c.caCert.NotAfter
}

func (c *EphemeralCA) CAPEM() []byte {
	if c == nil {
		return nil
	}
	return slices.Clone(c.caPEM)
}

func (c *EphemeralCA) CACert() *x509.Certificate {
	if c == nil {
		return nil
	}
	return c.caCert
}

func (c *EphemeralCA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if c != nil && c.caCert != nil {
		pool.AddCert(c.caCert)
	}
	return pool
}

func (c *EphemeralCA) WritePEMFile(path string) error {
	if c == nil || len(c.caPEM) == 0 {
		return errors.New("ephemeral CA is not initialized")
	}
	if path == "" {
		path = DefaultCACertPath
	}
	return writeFileAtomic(path, c.caPEM, 0o644)
}

func (c *EphemeralCA) LeafCertificateForHost(host string) (*tls.Certificate, error) {
	if c == nil {
		return nil, errors.New("ephemeral CA is nil")
	}
	normalized := normalizeCertHost(host)
	now := time.Now()

	if cached, ok := c.leaves.Get(normalized); ok && cached != nil && cached.Leaf != nil {
		if cached.Leaf.NotAfter.After(now.Add(1 * time.Hour)) {
			return cached, nil
		}
	}

	c.signMu.Lock()
	defer c.signMu.Unlock()

	if cached, ok := c.leaves.Get(normalized); ok && cached != nil && cached.Leaf != nil {
		if cached.Leaf.NotAfter.After(now.Add(1 * time.Hour)) {
			return cached, nil
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating leaf key for %s: %w", normalized, err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&leafKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling leaf public key: %w", err)
	}
	skiHash := sha256.Sum256(pubDER)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: normalized,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(leafCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          skiHash[:20],
		AuthorityKeyId:        c.caCert.SubjectKeyId,
	}
	if ip := net.ParseIP(normalized); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{normalized}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, &leafKey.PublicKey, c.caKey)
	if err != nil {
		return nil, fmt.Errorf("signing leaf certificate for %s: %w", normalized, err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parsing leaf certificate for %s: %w", normalized, err)
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{leafDER, c.caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	c.leaves.Add(normalized, cert)
	return cert, nil
}

func (c *EphemeralCA) ServerTLSConfig(fallbackHost string, onClientHello func(*tls.ClientHelloInfo)) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1", "h2"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if onClientHello != nil && hello != nil {
				onClientHello(hello)
			}
			host := fallbackHost
			if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
				host = hello.ServerName
			}
			return c.LeafCertificateForHost(host)
		},
	}
}

func normalizeCertHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return "localhost"
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil && splitHost != "" {
		h = splitHost
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "localhost"
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.ToLower(h)
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generating certificate serial number: %w", err)
	}
	if serial.Sign() <= 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}
