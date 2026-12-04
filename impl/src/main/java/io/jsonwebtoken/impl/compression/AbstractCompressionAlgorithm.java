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
package io.jsonwebtoken.impl.compression;

import io.jsonwebtoken.CompressionCodec;
import io.jsonwebtoken.CompressionException;
import io.jsonwebtoken.impl.io.Streams;
import io.jsonwebtoken.impl.lang.Bytes;
import io.jsonwebtoken.impl.lang.CheckedFunction;
import io.jsonwebtoken.impl.lang.Function;
import io.jsonwebtoken.impl.lang.PropagatingExceptionFunction;
import io.jsonwebtoken.io.CompressionAlgorithm;
import io.jsonwebtoken.lang.Assert;
import io.jsonwebtoken.lang.Objects;
import io.jsonwebtoken.lang.Strings;

import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Abstract class that asserts arguments and wraps IOException with CompressionException.
 *
 * @since 0.6.0
 */
@SuppressWarnings("deprecation")
public abstract class AbstractCompressionAlgorithm implements CompressionAlgorithm, CompressionCodec {

    /**
     * Name of the system property that may be set to a positive number of bytes to change the
     * {@link #DEFAULT_MAX_DECOMPRESSED_SIZE default maximum decompressed size}.  Values that are not positive
     * integers are ignored and the default is used instead.
     */
    static final String MAX_DECOMPRESSED_SIZE_PROPERTY_NAME = "io.jsonwebtoken.impl.compression.maxDecompressedSize";

    /**
     * The default maximum number of bytes (8 MiB) that may be produced when decompressing data.
     *
     * <p>Algorithms like DEFLATE can achieve compression ratios of roughly 1000:1 for highly redundant input, so a
     * tiny compressed payload (for example, in a JWE created by anyone with the recipient's public key, or an
     * unprotected JWT parsed with unsecured decompression enabled) could otherwise inflate to gigabytes and exhaust
     * available memory (a 'zip bomb').  JWT payloads are almost always only a few kilobytes (commonly bounded by
     * ~8 KB HTTP header limits), so 8 MiB is orders of magnitude larger than any reasonable token payload while still
     * bounding the memory any single token may consume.  It is also a power-of-two multiple of the buffer sizes
     * used when reading decompressed data, so buffers never need to grow beyond this size.</p>
     *
     * @see #MAX_DECOMPRESSED_SIZE_PROPERTY_NAME
     */
    static final long DEFAULT_MAX_DECOMPRESSED_SIZE = 8L * 1024L * 1024L;

    private static final String MAX_DECOMPRESSED_SIZE_EXCEEDED_MSG = "Decompressed data exceeds the maximum " +
            "allowed size of %s bytes.  This could reflect a malicious ('zip bomb') payload.  If larger " +
            "decompressed payloads are expected, the limit may be increased via the '" +
            MAX_DECOMPRESSED_SIZE_PROPERTY_NAME + "' system property.";

    /**
     * Returns the maximum number of bytes that may be produced when decompressing data.
     *
     * @return the maximum number of bytes that may be produced when decompressing data.
     */
    static long getMaxDecompressedSize() {
        long max;
        try {
            max = Long.getLong(MAX_DECOMPRESSED_SIZE_PROPERTY_NAME, DEFAULT_MAX_DECOMPRESSED_SIZE);
        } catch (SecurityException e) { // can't read the system property, so use the default
            max = DEFAULT_MAX_DECOMPRESSED_SIZE;
        }
        return max > 0 ? max : DEFAULT_MAX_DECOMPRESSED_SIZE;
    }

    private static CompressionException maxDecompressedSizeExceeded(long max) {
        String msg = String.format(MAX_DECOMPRESSED_SIZE_EXCEEDED_MSG, max);
        return new CompressionException(msg);
    }

    private static <T, R> Function<T, R> propagate(CheckedFunction<T, R> fn, String msg) {
        return new PropagatingExceptionFunction<>(fn, CompressionException.class, msg);
    }

    private static <T, R> Function<T, R> forCompression(CheckedFunction<T, R> fn) {
        return propagate(fn, "Compression failed.");
    }

    private static <T, R> Function<T, R> forDecompression(CheckedFunction<T, R> fn) {
        return propagate(fn, "Decompression failed.");
    }

    private final String id;
    private final Function<OutputStream, OutputStream> OS_WRAP_FN;
    private final Function<InputStream, InputStream> IS_WRAP_FN;
    private final Function<byte[], byte[]> COMPRESS_FN;

    private final Function<byte[], byte[]> DECOMPRESS_FN;

    protected AbstractCompressionAlgorithm(String id) {
        this.id = Assert.hasText(Strings.clean(id), "id argument cannot be null or empty.");
        this.OS_WRAP_FN = forCompression(new CheckedFunction<OutputStream, OutputStream>() {
            @Override
            public OutputStream apply(OutputStream out) throws Exception {
                return doCompress(out);
            }
        });
        this.COMPRESS_FN = forCompression(new CheckedFunction<byte[], byte[]>() {
            @Override
            public byte[] apply(byte[] data) throws Exception {
                return doCompress(data);
            }
        });
        this.IS_WRAP_FN = forDecompression(new CheckedFunction<InputStream, InputStream>() {
            @Override
            public InputStream apply(InputStream is) throws Exception {
                return doDecompress(is);
            }
        });
        this.DECOMPRESS_FN = forDecompression(new CheckedFunction<byte[], byte[]>() {
            @Override
            public byte[] apply(byte[] data) throws Exception {
                return doDecompress(data);
            }
        });
    }

    @Override
    public String getId() {
        return this.id;
    }

    @Override
    public String getAlgorithmName() {
        return getId();
    }

    @Override
    public final OutputStream compress(final OutputStream out) throws CompressionException {
        return OS_WRAP_FN.apply(out);
    }

    protected abstract OutputStream doCompress(OutputStream out) throws IOException;

    @Override
    public final InputStream decompress(InputStream is) throws CompressionException {
        InputStream decompressed = IS_WRAP_FN.apply(is);
        // never allow more than the maximum number of decompressed bytes to be read to prevent 'zip bomb' attacks:
        return new BoundedInputStream(decompressed, getMaxDecompressedSize());
    }

    protected abstract InputStream doDecompress(InputStream is) throws IOException;

    @Override
    public final byte[] compress(byte[] content) {
        if (Bytes.isEmpty(content)) return Bytes.EMPTY;
        return this.COMPRESS_FN.apply(content);
    }

    private byte[] doCompress(byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        OutputStream compression = compress(out);
        try {
            compression.write(data);
            compression.flush();
        } finally {
            Objects.nullSafeClose(compression);
        }
        return out.toByteArray();
    }


    /**
     * Asserts the compressed bytes is not null and calls {@link #doDecompress(byte[]) doDecompress}
     *
     * @param compressed compressed bytes
     * @return decompressed bytes
     * @throws CompressionException if {@link #doDecompress(byte[]) doDecompress} throws an IOException, or if the
     *                              decompressed data exceeds the maximum allowed size
     */
    @Override
    public final byte[] decompress(byte[] compressed) {
        if (Bytes.isEmpty(compressed)) return Bytes.EMPTY;
        return this.DECOMPRESS_FN.apply(compressed);
    }

    /**
     * Implement this method to do the actual work of decompressing the compressed bytes.
     *
     * @param compressed compressed bytes
     * @return decompressed bytes
     * @throws IOException if the decompression runs into an IO problem
     */
    protected byte[] doDecompress(byte[] compressed) throws IOException {
        InputStream is = Streams.of(compressed);
        InputStream decompress = decompress(is);
        byte[] buffer = new byte[512];
        ByteArrayOutputStream out = new ByteArrayOutputStream(buffer.length);
        int read = 0;
        try {
            while (read != Streams.EOF) {
                read = decompress.read(buffer); //assignment separate from loop invariant check for code coverage checks
                if (read > 0) out.write(buffer, 0, read);
            }
        } finally {
            Objects.nullSafeClose(decompress);
        }
        return out.toByteArray();
    }

    /**
     * An {@code InputStream} that throws a {@link CompressionException} if more than a maximum number of bytes are
     * read from the wrapped (decompressing) stream, ensuring highly-compressed ('zip bomb') data cannot exhaust
     * available memory or CPU.  Once the maximum has been exceeded, all subsequent reads will also fail.
     */
    static final class BoundedInputStream extends FilterInputStream {

        private final long max;
        private long count;
        private long markedCount;

        BoundedInputStream(InputStream in, long max) {
            super(in);
            this.max = max;
        }

        private void assertWithinMax() {
            if (this.count > this.max) {
                throw maxDecompressedSizeExceeded(this.max);
            }
        }

        private void add(long n) {
            if (n > 0) { // n can be -1 for EOF, and 0 for no bytes read
                this.count += n;
            }
            assertWithinMax();
        }

        @Override
        public int read() throws IOException {
            assertWithinMax();
            int b = super.read();
            add(b != Streams.EOF ? 1 : 0);
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            assertWithinMax();
            int n = super.read(b, off, len);
            add(n);
            return n;
        }

        @Override
        public long skip(long n) throws IOException {
            assertWithinMax();
            // skipping still decompresses, so skip at most one byte past the maximum, enough to detect it is exceeded:
            long allowed = this.max - this.count;
            long skipped = super.skip(allowed < n ? allowed + 1 : n);
            add(skipped);
            return skipped;
        }

        @Override
        public synchronized void mark(int readlimit) {
            super.mark(readlimit);
            this.markedCount = this.count;
        }

        @Override
        public synchronized void reset() throws IOException {
            super.reset();
            this.count = this.markedCount;
        }
    }

    /**
     * A {@code ByteArrayOutputStream} that throws a {@link CompressionException} instead of accepting more than a
     * maximum number of (decompressed) bytes, ensuring highly-compressed ('zip bomb') data cannot exhaust available
     * memory.
     */
    static final class BoundedOutputStream extends ByteArrayOutputStream {

        private final long max;

        BoundedOutputStream(long max) {
            super();
            this.max = max;
        }

        private void assertWithinMax(int len) {
            if (this.count + (long) len > this.max) {
                throw maxDecompressedSizeExceeded(this.max);
            }
        }

        @Override
        public synchronized void write(int b) {
            assertWithinMax(1);
            super.write(b);
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) {
            assertWithinMax(len);
            super.write(b, off, len);
        }
    }
}
