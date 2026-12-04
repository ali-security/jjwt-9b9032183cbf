/*
 * Copyright (C) 2015 jsonwebtoken.io
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.jsonwebtoken.impl.compression

import io.jsonwebtoken.CompressionException
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.impl.io.Streams
import io.jsonwebtoken.impl.lang.Bytes
import io.jsonwebtoken.io.CompressionAlgorithm
import org.junit.Test

import static org.junit.Assert.*

/**
 * @since 0.6.0
 */
class AbstractCompressionAlgorithmTest {

    static final long MAX = AbstractCompressionAlgorithm.DEFAULT_MAX_DECOMPRESSED_SIZE

    static final String MAX_PROPERTY = AbstractCompressionAlgorithm.MAX_DECOMPRESSED_SIZE_PROPERTY_NAME

    static final List<AbstractCompressionAlgorithm> ALGS =
            [Jwts.ZIP.DEF, Jwts.ZIP.GZIP] as List<AbstractCompressionAlgorithm>

    /**
     * Compresses {@code size} zero bytes with the specified algorithm, without needing to allocate all of them at once,
     * producing highly-compressed ('zip bomb') data.
     */
    static byte[] compressZeros(CompressionAlgorithm alg, long size) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream()
        OutputStream out = alg.compress(baos)
        byte[] chunk = new byte[64 * 1024]
        long remaining = size
        try {
            while (remaining > 0) {
                int len = (int) Math.min((long) chunk.length, remaining)
                out.write(chunk, 0, len)
                remaining -= len
            }
        } finally {
            out.close()
        }
        return baos.toByteArray()
    }

    static void assertMaxExceeded(Throwable t, long max) {
        assertTrue t instanceof CompressionException
        String prefix = "Decompressed data exceeds the maximum allowed size of ${max} bytes."
        assertTrue t.getMessage().startsWith(prefix)
    }

    static byte[] readAll(InputStream stream) {
        ByteArrayOutputStream out = new ByteArrayOutputStream()
        byte[] buf = new byte[8192]
        int n = 0
        while (n != Streams.EOF) {
            n = stream.read(buf)
            if (n > 0) out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    @Test
    void testDefaultMaxDecompressedSize() {
        assertEquals 8L * 1024 * 1024, MAX
        assertNull System.getProperty(MAX_PROPERTY)
        assertEquals MAX, AbstractCompressionAlgorithm.getMaxDecompressedSize()
    }

    @Test
    void testMaxDecompressedSizeInvalidSystemPropertyValues() {
        for (String invalid : ['', 'foo', '0', '-1']) {
            try {
                System.setProperty(MAX_PROPERTY, invalid)
                assertEquals MAX, AbstractCompressionAlgorithm.getMaxDecompressedSize()
            } finally {
                System.clearProperty(MAX_PROPERTY)
            }
        }
    }

    /**
     * Highly compressed ('zip bomb') data must not be fully decompressed into memory.
     */
    @Test
    void testDecompressBytesZipBomb() {
        for (AbstractCompressionAlgorithm alg : ALGS) {
            byte[] bomb = compressZeros(alg, 8 * MAX) // 64 MiB of zeros
            assertTrue bomb.length < 128 * 1024 // compressed to only tens of kilobytes
            try {
                alg.decompress(bomb)
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
        }
    }

    /**
     * Highly compressed ('zip bomb') data must not be fully decompressed into memory when streaming.
     */
    @Test
    void testDecompressStreamZipBomb() {
        for (AbstractCompressionAlgorithm alg : ALGS) {
            byte[] bomb = compressZeros(alg, 8 * MAX) // 64 MiB of zeros
            InputStream stream = alg.decompress(Streams.of(bomb))
            byte[] buf = new byte[8192]
            long total = 0
            try {
                int n = 0
                while (n != Streams.EOF) {
                    n = stream.read(buf)
                    if (n > 0) total += n
                }
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
                assertTrue total <= MAX
            }
            // once exceeded, subsequent reads must continue to fail:
            try {
                stream.read()
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
            try {
                stream.read(buf)
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
            try {
                stream.skip(1)
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
            stream.close()
        }
    }

    @Test
    void testDecompressExactlyMaxSize() {
        byte[] data = new byte[(int) MAX]
        Arrays.fill(data, (byte) 0x61) // 'a'
        for (AbstractCompressionAlgorithm alg : ALGS) {
            byte[] compressed = alg.compress(data)
            assertArrayEquals data, alg.decompress(compressed)
            assertArrayEquals data, readAll(alg.decompress(Streams.of(compressed)))
        }
    }

    @Test
    void testDecompressOneByteMoreThanMaxSize() {
        for (AbstractCompressionAlgorithm alg : ALGS) {
            byte[] compressed = compressZeros(alg, MAX + 1)
            try {
                alg.decompress(compressed)
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
            try {
                readAll(alg.decompress(Streams.of(compressed)))
                fail()
            } catch (CompressionException expected) {
                assertMaxExceeded(expected, MAX)
            }
        }
    }

    @Test
    void testMaxDecompressedSizeSystemProperty() {
        try {
            System.setProperty(MAX_PROPERTY, '1024')
            assertEquals 1024L, AbstractCompressionAlgorithm.getMaxDecompressedSize()
            for (AbstractCompressionAlgorithm alg : ALGS) {
                byte[] data = new byte[1024]
                assertArrayEquals data, alg.decompress(alg.compress(data))
                try {
                    alg.decompress(alg.compress(new byte[1025]))
                    fail()
                } catch (CompressionException expected) {
                    assertMaxExceeded(expected, 1024)
                }
            }

            // larger values allow larger payloads:
            System.setProperty(MAX_PROPERTY, String.valueOf(MAX * 2))
            byte[] data = new byte[(int) (MAX + 1)]
            for (AbstractCompressionAlgorithm alg : ALGS) {
                assertArrayEquals data, alg.decompress(alg.compress(data))
            }
        } finally {
            System.clearProperty(MAX_PROPERTY)
        }
    }

    @Test
    void testBoundedInputStreamSingleByteReads() {
        def stream = new AbstractCompressionAlgorithm.BoundedInputStream(Streams.of(new byte[3]), 3)
        3.times { assertEquals 0, stream.read() }
        assertEquals Streams.EOF, stream.read() // exactly the maximum is allowed

        stream = new AbstractCompressionAlgorithm.BoundedInputStream(Streams.of(new byte[4]), 3)
        3.times { assertEquals 0, stream.read() }
        try {
            stream.read()
            fail()
        } catch (CompressionException expected) {
            assertMaxExceeded(expected, 3)
        }
    }

    @Test
    void testBoundedInputStreamSkip() {
        def stream = new AbstractCompressionAlgorithm.BoundedInputStream(Streams.of(new byte[10]), 4)
        assertEquals 2, stream.skip(2)
        assertEquals 0, stream.read()
        try {
            stream.skip(100) // never skips more than one byte past the maximum
            fail()
        } catch (CompressionException expected) {
            assertMaxExceeded(expected, 4)
        }

        stream = new AbstractCompressionAlgorithm.BoundedInputStream(Streams.of(new byte[10]), Long.MAX_VALUE)
        assertEquals 10, stream.skip(Long.MAX_VALUE)
        assertEquals Streams.EOF, stream.read()
    }

    @Test
    void testBoundedInputStreamMarkReset() {
        byte[] data = [1, 2, 3, 4] as byte[]
        def stream = new AbstractCompressionAlgorithm.BoundedInputStream(Streams.of(data), 4)
        assertTrue stream.markSupported()
        stream.mark(4)
        byte[] buf = new byte[4]
        assertEquals 4, stream.read(buf)
        stream.reset()
        // re-reading the same bytes after a reset does not count against the maximum:
        Arrays.fill(buf, (byte) 0)
        assertEquals 4, stream.read(buf)
        assertArrayEquals data, buf
        assertEquals Streams.EOF, stream.read()
    }

    @Test
    void testBoundedOutputStream() {
        def out = new AbstractCompressionAlgorithm.BoundedOutputStream(4)
        out.write(1)
        out.write([2, 3, 4] as byte[], 0, 3)
        assertArrayEquals([1, 2, 3, 4] as byte[], out.toByteArray())
        try {
            out.write(5)
            fail()
        } catch (CompressionException expected) {
            assertMaxExceeded(expected, 4)
        }
        try {
            out.write([5] as byte[], 0, 1)
            fail()
        } catch (CompressionException expected) {
            assertMaxExceeded(expected, 4)
        }
        assertEquals 4, out.size()
    }

    @Test
    void testCompressNull() {
        def alg = new ExceptionThrowingAlgorithm()
        assertSame Bytes.EMPTY, alg.compress((byte[])null)
    }

    @Test
    void testCompressEmpty() {
        def alg = new ExceptionThrowingAlgorithm()
        assertSame Bytes.EMPTY, alg.compress(new byte[0])
    }

    @Test(expected = CompressionException.class)
    void testCompressWithException() {
        def alg = new ExceptionThrowingAlgorithm()
        alg.compress(new byte[1])
    }

    @Test
    void testDecompressEmpty() {
        def alg = new ExceptionThrowingAlgorithm()
        assertSame Bytes.EMPTY, alg.decompress(new byte[0])
    }

    @Test(expected = CompressionException.class)
    void testDecompressWithException() {
        def alg = new ExceptionThrowingAlgorithm()
        alg.decompress(new byte[1])
    }

    @Test
    void testGetId() {
        assertEquals "Test", new ExceptionThrowingAlgorithm().getId()
    }

    @Test
    void testAlgorithmName() {
        assertEquals "Test", new ExceptionThrowingAlgorithm().getAlgorithmName()
    }

    static class ExceptionThrowingAlgorithm extends AbstractCompressionAlgorithm {

        ExceptionThrowingAlgorithm() {
            super("Test")
        }

        @Override
        protected OutputStream doCompress(OutputStream out) throws IOException {
            throw new IOException("Test Wrap OutputStream Exception")
        }

        @Override
        protected InputStream doDecompress(InputStream is) throws IOException {
            throw new IOException("Test Wrap InputStream Exception")
        }

        @Override
        protected byte[] doDecompress(byte[] payload) throws IOException {
            throw new IOException("Test Decompress Exception")
        }
    }
}
