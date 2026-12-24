// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe // import "go.opentelemetry.io/obi/pkg/softprobe"

import (
	"bufio"
	"encoding/binary"
)

const (
	tlsRecordTypeHandshake   = 0x16
	tlsHandshakeTypeHello    = 0x01
	tlsExtensionServerName   = 0x0000
	tlsServerNameTypeHost    = 0x00
	tlsRecordHeaderLen       = 5
	tlsHandshakeHeaderLen    = 4
	maxTLSClientHelloRecords = 8
)

// peekTLSClientHelloSNI extracts the SNI host_name from a TLS ClientHello
// without consuming bytes from br. It reads at most maxBytes (default 16KB) and
// returns ("", false) when the ClientHello is incomplete, oversized, or
// malformed; callers fall back to destination-based policy decisions.
func peekTLSClientHelloSNI(br *bufio.Reader, maxBytes int) (string, bool) {
	if br == nil {
		return "", false
	}
	if maxBytes <= 0 || maxBytes > maxTLSClientHelloBytes {
		maxBytes = maxTLSClientHelloBytes
	}

	var handshake []byte
	offset := 0
	for range maxTLSClientHelloRecords {
		if offset+5 > maxBytes {
			return "", false
		}
		header, err := br.Peek(offset + 5)
		if err != nil || len(header) < offset+5 {
			return "", false
		}
		record := header[offset:]
		if record[0] != tlsRecordTypeHandshake {
			return "", false
		}
		recordLen := int(binary.BigEndian.Uint16(record[3:5]))
		if recordLen <= 0 || offset+5+recordLen > maxBytes {
			return "", false
		}
		total := offset + 5 + recordLen
		buf, err := br.Peek(total)
		if err != nil || len(buf) < total {
			return "", false
		}
		handshake = append(handshake, buf[offset+5:total]...)
		offset = total

		if len(handshake) < tlsHandshakeHeaderLen {
			continue
		}
		if handshake[0] != tlsHandshakeTypeHello {
			return "", false
		}
		helloLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if helloLen <= 0 || tlsHandshakeHeaderLen+helloLen > maxBytes {
			return "", false
		}
		if len(handshake) >= tlsHandshakeHeaderLen+helloLen {
			return parseClientHelloSNI(handshake[tlsHandshakeHeaderLen : tlsHandshakeHeaderLen+helloLen])
		}
	}
	return "", false
}

func parseClientHelloSNI(body []byte) (string, bool) {
	// version(2) + random(32)
	if len(body) < 34 {
		return "", false
	}
	pos := 34

	if pos >= len(body) {
		return "", false
	}
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return "", false
	}
	pos += sessionIDLen

	if pos+2 > len(body) {
		return "", false
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+cipherSuitesLen > len(body) {
		return "", false
	}
	pos += cipherSuitesLen

	if pos >= len(body) {
		return "", false
	}
	compressionLen := int(body[pos])
	pos++
	if pos+compressionLen > len(body) {
		return "", false
	}
	pos += compressionLen

	if pos == len(body) {
		return "", true
	}
	if pos+2 > len(body) {
		return "", false
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := min(pos+extensionsLen, len(body))

	for pos+tlsHandshakeHeaderLen <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += tlsHandshakeHeaderLen
		if pos+extLen > end {
			return "", false
		}
		if extType == tlsExtensionServerName {
			return parseServerNameExtension(body[pos : pos+extLen])
		}
		pos += extLen
	}
	return "", true
}

func parseServerNameExtension(ext []byte) (string, bool) {
	if len(ext) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	end := min(2+listLen, len(ext))
	pos := 2
	for pos+3 <= end {
		nameType := ext[pos]
		nameLen := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
		pos += 3
		if nameLen <= 0 || pos+nameLen > end {
			return "", false
		}
		if nameType == tlsServerNameTypeHost {
			name := ext[pos : pos+nameLen]
			if len(name) > defaultTLSServerNameLen {
				return "", false
			}
			return string(name), true
		}
		pos += nameLen
	}
	return "", true
}
