/*
 * Copyright (C) 2019 jsonwebtoken.io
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
import io.jsonwebtoken.io.Decoders
import org.junit.Test

import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

import static org.junit.Assert.*

/**
 * @since 0.10.8
 */
class DeflateCompressionCodecTest {

    /**
     * Test case for <a href="https://github.com/jwtk/jjwt/issues/536">Issue 536</a>.
     */
    @Test
    void testBackwardsCompatibility_0_10_6() {
        final String jwtFrom0106 = 'eyJhbGciOiJub25lIiwiemlwIjoiREVGIn0.eNqqVsosLlayUspNVdJRKi5NAjJLi1OLgJzMxBIlK0sTMzMLEwsDAx2l1IoCJSsTQwMjExOQQC0AAAD__w.'
        Jwts.parser().unsecured().unsecuredDecompression().build().parseUnsecuredClaims(jwtFrom0106) // no exception should be thrown
    }

    /**
     * Test to ensure that, even if the backwards-compatibility fallback method throws an exception, that the first
     * one is retained/re-thrown to reflect the correct/expected implementation.
     */
    @Test
    void testBackwardsCompatibilityRetainsFirstIOException() {

        final String compressedFrom0_10_6 = 'eNqqVsosLlayUspNVdJRKi5NAjJLi1OLgJzMxBIlK0sTMzMLEwsDAx2l1IoCJSsTQwMjExOQQC0AAAD__w'
        byte[] invalid = Decoders.BASE64URL.decode(compressedFrom0_10_6)

        IOException unexpected = new IOException("foo")

        def codec = new DeflateCompressionAlgorithm() {
            @Override
            byte[] doDecompressBackCompat(byte[] compressed) throws IOException {
                throw unexpected
            }
        }

        try {
            codec.decompress(invalid)
        } catch (CompressionException ce) {
            assertNotSame(unexpected, ce.getCause())
        }
    }

    /**
     * Creates highly-compressed ('zip bomb') data of {@code size} zero bytes in the same (sync-flushed, without a
     * final block) format created by 0.10.6 and earlier, which requires the backwards-compatibility fallback to
     * decompress.
     */
    static byte[] syncFlushedZeros(long size) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream()
        Deflater deflater = new Deflater()
        DeflaterOutputStream out = new DeflaterOutputStream(baos, deflater, 512, true)
        byte[] chunk = new byte[64 * 1024]
        long remaining = size
        try {
            while (remaining > 0) {
                int len = (int) Math.min((long) chunk.length, remaining)
                out.write(chunk, 0, len)
                remaining -= len
            }
            out.flush() // sync flush, but do not finish
            return baos.toByteArray()
        } finally {
            deflater.end()
        }
    }

    /**
     * Ensures the 0.10.6 backwards-compatibility fallback still works for data that does not exceed the maximum
     * decompressed size.
     */
    @Test
    void testBackwardsCompatibilityWithinMaxDecompressedSize() {
        byte[] compressed = syncFlushedZeros(1024)
        def codec = new DeflateCompressionAlgorithm()
        assertArrayEquals(new byte[1024], codec.doDecompressBackCompat(compressed))
        assertArrayEquals(new byte[1024], codec.decompress(compressed))
    }

    /**
     * Ensures the 0.10.6 backwards-compatibility fallback cannot be used to decompress highly compressed
     * ('zip bomb') data beyond the maximum decompressed size.
     */
    @Test
    void testBackwardsCompatibilityZipBomb() {
        long max = AbstractCompressionAlgorithm.DEFAULT_MAX_DECOMPRESSED_SIZE
        byte[] bomb = syncFlushedZeros(8 * max) // 64 MiB of zeros
        def codec = new DeflateCompressionAlgorithm()
        try {
            codec.doDecompressBackCompat(bomb)
            fail()
        } catch (CompressionException expected) {
            AbstractCompressionAlgorithmTest.assertMaxExceeded(expected, max)
        }
        try {
            codec.decompress(bomb)
            fail()
        } catch (CompressionException expected) {
            AbstractCompressionAlgorithmTest.assertMaxExceeded(expected, max)
        }
    }
}
