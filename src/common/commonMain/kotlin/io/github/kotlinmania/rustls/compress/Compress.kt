// port-lint: source compress.rs
package io.github.kotlinmania.rustls.compress

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.std.sync.nonpoison.mutex.Mutex
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU24
import io.github.kotlinmania.rustls.msgs.handshake.CertificatePayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.CompressedCertificatePayload

// Certificate compression and decompression support
//
// This crate supports compression and decompression everywhere
// certificates are used, in accordance with [RFC8879][rfc8879].
//
// Note that this is only supported for TLS1.3 connections.
//
// # Getting started
//
// Build this crate with the `brotli` and/or `zlib` crate features.  This
// adds dependencies on these crates.  They are used by default if enabled.
//
// We especially recommend `brotli` as it has the widest deployment so far.
//
// # Custom compression/decompression implementations
//
// 1. Implement the [CertCompressor] and/or [CertDecompressor] traits
// 2. Provide those to:
//   - [`ClientConfig.certCompressors`][ccCc] or [`ServerConfig.certCompressors`][scCc].
//   - [`ClientConfig.certDecompressors`][ccCd] or [`ServerConfig.certDecompressors`][scCd].
//
// These are used in these circumstances:
//
// | Peer | Client authentication | Server authentication |
// | ---- | --------------------- | --------------------- |
// | *Client* | [`ClientConfig.certCompressors`][ccCc] | [`ClientConfig.certDecompressors`][ccCd] |
// | *Server* | [`ServerConfig.certDecompressors`][scCd] | [`ServerConfig.certCompressors`][scCc] |
//
// [rfc8879]: https://datatracker.ietf.org/doc/html/rfc8879

/**
 * Returns the supported `CertDecompressor` implementations enabled
 * by crate features.
 */
public fun defaultCertDecompressors(): List<CertDecompressor> = listOf(BROTLI_DECOMPRESSOR, ZLIB_DECOMPRESSOR)

/**
 * An available certificate decompression algorithm.
 */
public interface CertDecompressor {
    /**
     * Decompress `input`, writing the result to `output`.
     *
     * `output` is sized to match the declared length of the decompressed data.
     *
     * `Err(DecompressionFailed)` should be returned if decompression produces more, or fewer
     * bytes than fit in `output`, or if the `input` is in any way malformed.
     */
    public fun decompress(input: List<UByte>, output: MutableList<UByte>): Result<Unit, DecompressionFailed>

    /**
     * Which algorithm this decompressor handles.
     */
    public fun algorithm(): CertificateCompressionAlgorithm
}

/**
 * Returns the supported `CertCompressor` implementations enabled
 * by crate features.
 */
public fun defaultCertCompressors(): List<CertCompressor> = listOf(BROTLI_COMPRESSOR, ZLIB_COMPRESSOR)

/**
 * An available certificate compression algorithm.
 */
public interface CertCompressor {
    /**
     * Compress `input`, returning the result.
     *
     * `input` is consumed by this function so (if the underlying implementation
     * supports it) the compression can be performed in-place.
     *
     * `level` is a hint as to how much effort to expend on the compression.
     *
     * `Err(CompressionFailed)` may be returned for any reason.
     */
    public fun compress(input: List<UByte>, level: CompressionLevel): Result<List<UByte>, CompressionFailed>

    /**
     * Which algorithm this compressor handles.
     */
    public fun algorithm(): CertificateCompressionAlgorithm
}

/**
 * A hint for how many resources to dedicate to a compression.
 */
public sealed class CompressionLevel {
    /**
     * This compression is happening interactively during a handshake.
     *
     * Implementations may wish to choose a conservative compression level.
     */
    public data object Interactive : CompressionLevel()
    /**
     * The compression may be amortized over many connections.
     *
     * Implementations may wish to choose an aggressive compression level.
     */
    public data object Amortized : CompressionLevel()

    public fun rustEquals(other: CompressionLevel): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Interactive -> 0
        Amortized -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * A content-less error for when `CertDecompressor.decompress` fails.
 */
public open class DecompressionFailed {
    public companion object
}

/**
 * A content-less error for when `CertCompressor.compress` fails.
 */
public open class CompressionFailed {
    public companion object
}

/**
 * A certificate decompressor for the Zlib algorithm using the `zlib - rs` crate.
 */
public val ZLIB_DECOMPRESSOR: CertDecompressor = ZlibRsDecompressor()

public open class ZlibRsDecompressor : CertDecompressor {
    public override fun decompress(input: List<UByte>, output: MutableList<UByte>): Result<Unit, DecompressionFailed> {
        val outputLen = output.size
        return run {
            val matchVal = inflate.uncompressSlice(output, input, inflate.InflateConfig.default())
            when {
                matchVal.second == ReturnCode.Ok && matchVal.first.len() == outputLen -> {
                    val outputFilled = matchVal.first
                    Result.Ok<Unit, DecompressionFailed>(Unit)
                }
                else -> Result.Err<Unit, DecompressionFailed>(DecompressionFailed())
            }
        }
    }

    public override fun algorithm(): CertificateCompressionAlgorithm = CertificateCompressionAlgorithm.Zlib

    public companion object
}

/**
 * A certificate compressor for the Zlib algorithm using the `zlib - rs` crate.
 */
public val ZLIB_COMPRESSOR: CertCompressor = ZlibRsCompressor()

public open class ZlibRsCompressor : CertCompressor {
    public override fun compress(input: List<UByte>, level: CompressionLevel): Result<List<UByte>, CompressionFailed> {
        val output = MutableList((deflate.compressBound(input.size)).toInt()) { 0u.toUByte() }
        val config =
            when (level) {
                CompressionLevel.Interactive -> deflate.DeflateConfig.default()
                CompressionLevel.Amortized -> deflate.DeflateConfig.new(Z_BEST_COMPRESSION)
            }
        val (outputFilled, rc) = deflate.compressSlice(output, input, config)
        if (rc != ReturnCode.Ok) {
            return Result.Err<List<UByte>, CompressionFailed>(CompressionFailed())
        }
        val used = outputFilled.len()
        output.truncate(used)
        return Result.Ok<List<UByte>, CompressionFailed>(output)
    }

    public override fun algorithm(): CertificateCompressionAlgorithm = CertificateCompressionAlgorithm.Zlib

    public companion object
}

/**
 * A certificate decompressor for the brotli algorithm using the `brotli` crate.
 */
public val BROTLI_DECOMPRESSOR: CertDecompressor = BrotliDecompressor()

public open class BrotliDecompressor : CertDecompressor {
    public override fun decompress(input: List<UByte>, output: MutableList<UByte>): Result<Unit, DecompressionFailed> {
        val inCursor = Cursor.new(input)
        val outCursor = Cursor.new(output)
        when (val tryResult = BrotliDecompress(inCursor, outCursor).mapErr({ DecompressionFailed() })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, DecompressionFailed>(tryResult.errValue()) }
        if (outCursor.position().toInt() != outCursor.intoInner().len()) {
            return Result.Err<Unit, DecompressionFailed>(DecompressionFailed())
        }
        return Result.Ok<Unit, DecompressionFailed>(Unit)
    }

    public override fun algorithm(): CertificateCompressionAlgorithm = CertificateCompressionAlgorithm.Brotli

    public companion object
}

/**
 * A certificate compressor for the brotli algorithm using the `brotli` crate.
 */
public val BROTLI_COMPRESSOR: CertCompressor = BrotliCompressor()

public open class BrotliCompressor : CertCompressor {
    public override fun compress(input: List<UByte>, level: CompressionLevel): Result<List<UByte>, CompressionFailed> {
        val quality =
            when (level) {
                CompressionLevel.Interactive -> QUALITY_FAST
                CompressionLevel.Amortized -> QUALITY_SLOW
            }
        val output = Cursor.new(ArrayList(input.size / 2))
        val compressor = CompressorWriter.new(output, BUFFER_SIZE, quality, LGWIN)
        when (val tryResult = compressor.writeAll(input).mapErr({ CompressionFailed() })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, CompressionFailed>(tryResult.errValue()) }
        return Result.Ok<List<UByte>, CompressionFailed>(compressor.intoInner().intoInner())
    }

    public override fun algorithm(): CertificateCompressionAlgorithm = CertificateCompressionAlgorithm.Brotli

    public companion object
}

/**
 * Brotli buffer size.
 *
 * Chosen based on brotli `examples / compress.rs`.
 */
public val BUFFER_SIZE: Int = 4096

/**
 * This is the default lgwin parameter, see `BrotliEncoderInitParams()`
 */
public val LGWIN: UInt = 22u

/**
 * Compression quality we use for interactive compressions.
 * See <https://blog.cloudflare.com/results-experimenting-brotli> for data.
 */
public val QUALITY_FAST: UInt = 4u

/**
 * Compression quality we use for offline compressions (the maximum).
 */
public val QUALITY_SLOW: UInt = 11u

/**
 * An LRU cache for compressions.
 *
 * The prospect of being able to reuse a given compression for many connections
 * means we can afford to spend more time on that compression (by passing
 * `CompressionLevel.Amortized` to the compressor).
 */
public sealed class CompressionCache {
    /**
     * No caching happens, and compression happens each time using
     * `CompressionLevel.Interactive`.
     */
    public data object Disabled : CompressionCache()
    /**
     * Compressions are stored in an LRU cache.
     */
    public data class Enabled(public var value: CompressionCacheInner) : CompressionCache()

    /**
     * Return a `CompressionCacheEntry`, which is an owning
     * wrapper for a `CompressedCertificatePayload`.
     *
     * `compressor` is the compression function we have negotiated.
     * `original` is the uncompressed certificate message.
     */
    public open fun compressionFor(compressor: CertCompressor, original: CertificatePayloadTls13): Result<CompressionCacheEntry, CompressionFailed> =
        when (this) {
            CompressionCache.Disabled -> CompressionCache.uncachedCompression(compressor, original)
            is Enabled -> this.compressionForImpl(compressor, original)
        }

    public open fun compressionForImpl(compressor: CertCompressor, original: CertificatePayloadTls13): Result<CompressionCacheEntry, CompressionFailed> {
        val (maxSize, entries1) =
            when {
                this is Enabled -> {
                    val size = this.value.size
                    val entries = this.value.entries
                    Pair(size, entries)
                }
                else -> error("unreachable")
            }
        // context is a per-connection quantity, and included in the compressed data.
        // it is not suitable for inclusion in the cache.
        if (!original.context.field0.isEmpty()) {
            return CompressionCache.uncachedCompression(compressor, original)
        }
        // cache probe:
        val encoding = original.getEncoding()
        val algorithm = compressor.algorithm()
        val cache = when (val tryResult = entries1.lock().mapErr({ CompressionFailed() })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressionCacheEntry, CompressionFailed>(tryResult.errValue()) }
        for ((i, item) in cache.iter().mapIndexed { index, item -> Pair(index, item) }) {
            if (item.algorithm == algorithm && item.original == encoding) {
                // this item is now MRU
                val item1 = cache.remove(i).unwrap()
                cache.addLast(item1.clone())
                return Result.Ok<CompressionCacheEntry, CompressionFailed>(item1)
            }
        }
        (cache).let { }
        // do compression:
        val uncompressedLen = encoding.len().toUInt()
        val compressed = when (val tryResult = compressor.compress(encoding.clone(), CompressionLevel.Amortized)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressionCacheEntry, CompressionFailed>(tryResult.errValue()) }
        val newEntry = CompressionCacheEntry(algorithm = algorithm, original = encoding, compressed = CompressedCertificatePayload(alg = algorithm, uncompressedLen = uncompressedLen, compressed = PayloadU24(Payload.new(compressed))))
        // insert into cache
        val cache1 = when (val tryResult = entries1.lock().mapErr({ CompressionFailed() })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressionCacheEntry, CompressionFailed>(tryResult.errValue()) }
        if (cache1.len() == maxSize) {
            cache1.removeFirstOrNull()
        }
        cache1.addLast(newEntry.clone())
        return Result.Ok<CompressionCacheEntry, CompressionFailed>(newEntry)
    }

    public companion object {
        /**
         * Make a `CompressionCache` that stores up to `size` compressed
         * certificate messages.
         */
        public fun new(size: Int): CompressionCache {
            if (size == 0) {
                return CompressionCache.Disabled
            }
            return CompressionCache.Enabled(CompressionCacheInner(size = size, entries = Mutex.new(VecDeque.withCapacity(size))))
        }

        /**
         * Compress `original` using `compressor` at `Interactive` level.
         */
        public fun uncachedCompression(compressor: CertCompressor, original: CertificatePayloadTls13): Result<CompressionCacheEntry, CompressionFailed> {
            val algorithm = compressor.algorithm()
            val encoding = original.getEncoding()
            val uncompressedLen = encoding.len().toUInt()
            val compressed = when (val tryResult = compressor.compress(encoding, CompressionLevel.Interactive)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompressionCacheEntry, CompressionFailed>(tryResult.errValue()) }
            // this `CompressionCacheEntry` in fact never makes it into the cache, so
            // `original` is left empty
            return Result.Ok<CompressionCacheEntry, CompressionFailed>(CompressionCacheEntry(algorithm = algorithm, original = mutableListOf(), compressed = CompressedCertificatePayload(alg = algorithm, uncompressedLen = uncompressedLen, compressed = PayloadU24(Payload.new(compressed)))))
        }

        public fun default(): CompressionCache = CompressionCache.new(4)
    }
}

/**
 * Innards of an enabled CompressionCache.
 *
 * You cannot make one of these directly. Use [CompressionCache.new].
 */
public open class CompressionCacheInner internal constructor(
    /**
     * Maximum size of underlying storage.
     */
    public var size: Int,
    entriesCtorArg: Mutex<VecDeque<CompressionCacheEntry, Global>>,
) {
    /**
     * LRU-order entries.
     *
     * First is least-used, last is most-used.
     */
    public var entries: Mutex<VecDeque<CompressionCacheEntry, Global>> = entriesCtorArg
        internal set

    public companion object {
        public operator fun invoke(
            size: Int,
            entries: Mutex<VecDeque<CompressionCacheEntry, Global>>,
        ): CompressionCacheInner = CompressionCacheInner(
            size = size,
            entriesCtorArg = entries,
        )
    }
}

public open class CompressionCacheEntry(
    // cache key is algorithm + original:
    public var algorithm: CertificateCompressionAlgorithm,
    public var original: List<UByte>,
    // cache value is compression result:
    public var compressed: CompressedCertificatePayload,
) {
    public open fun compressedCertPayload(): CompressedCertificatePayload = this.compressed.asBorrowed()

    public companion object
}
