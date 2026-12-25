// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package softprobe

import (
	"bufio"
	"io"
	"strings"
	"sync"
)

const (
	smallProtocolBufSize = 4096
	pooledWriteBufSize   = defaultProxyBufSize

	proxyMySQLPort      = 3306
	proxyMySQLAdminPort = 33060
	proxyPostgresPort   = 5432
	proxyPostgresAlt    = 5433
	proxyRedisPort      = 6379
	proxyRedisAltPort   = 6380
)

var (
	emptyReader = strings.NewReader("")

	proxyReaderPool = sync.Pool{
		New: func() any { return bufio.NewReaderSize(emptyReader, defaultProxyBufSize) },
	}
	smallProxyReaderPool = sync.Pool{
		New: func() any { return bufio.NewReaderSize(emptyReader, smallProtocolBufSize) },
	}
	proxyWriterPool = sync.Pool{
		New: func() any { return bufio.NewWriterSize(io.Discard, pooledWriteBufSize) },
	}
	copyBufferPool = sync.Pool{
		New: func() any {
			b := make([]byte, defaultProxyBufSize)
			return &b
		},
	}
)

func useSmallProxyBuffer(origPort uint16) bool {
	switch origPort {
	case proxyMySQLPort, proxyMySQLAdminPort, proxyPostgresPort, proxyPostgresAlt, proxyRedisPort, proxyRedisAltPort:
		return true
	default:
		return false
	}
}

func acquireProxyReader(r io.Reader, origPort uint16) *bufio.Reader {
	var pool *sync.Pool
	if useSmallProxyBuffer(origPort) {
		pool = &smallProxyReaderPool
	} else {
		pool = &proxyReaderPool
	}
	br := pool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func releaseProxyReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	size := br.Size()
	br.Reset(emptyReader)
	if size == smallProtocolBufSize {
		smallProxyReaderPool.Put(br)
		return
	}
	proxyReaderPool.Put(br)
}

func acquireProxyWriter(w io.Writer) *bufio.Writer {
	bw := proxyWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func releaseProxyWriter(bw *bufio.Writer) {
	if bw == nil {
		return
	}
	bw.Reset(io.Discard)
	proxyWriterPool.Put(bw)
}

func acquireCopyBuffer() []byte {
	bufp := copyBufferPool.Get().(*[]byte)
	return (*bufp)[:cap(*bufp)]
}

func releaseCopyBuffer(buf []byte) {
	if cap(buf) == 0 {
		return
	}
	buf = buf[:cap(buf)]
	copyBufferPool.Put(&buf)
}
