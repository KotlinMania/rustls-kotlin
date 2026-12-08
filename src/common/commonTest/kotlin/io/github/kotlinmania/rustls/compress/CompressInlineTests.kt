// port-lint: tests compress.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.compress

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.sync.atomic.AtomicBool
import io.github.kotlinmania.rustlang.core.sync.atomic.Ordering
import io.github.kotlinmania.rustlang.core.sync.atomic.load
import io.github.kotlinmania.rustlang.core.sync.atomic.store
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.CertificatePayloadTls13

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

public fun testCompressor(comp: CertCompressor, decomp: CertDecompressor) {
    check(comp.algorithm() == decomp.algorithm())
    for (sz in listOf(16, 64, 512, 2048, 8192, 16384)) {
        testTrivialPairwise(comp, decomp, sz)
    }
    testDecompressWrongLen(comp, decomp)
    testDecompressGarbage(decomp)
}

public fun testTrivialPairwise(comp: CertCompressor, decomp: CertDecompressor, plainLen: Int) {
    val original = MutableList(plainLen) { 0u.toUByte() }
    for (level in listOf(CompressionLevel.Interactive, CompressionLevel.Amortized)) {
        val compressed = comp.compress(original.toMutableList(), level).unwrap()
        println("${comp.algorithm()} compressed trivial ${original.size} -> ${compressed.len()} using $level level")
        val recovered = MutableList(plainLen) { 0xffu.toUByte() }
        decomp.decompress(compressed, recovered).unwrap()
        check(original == recovered)
    }
}

public fun testDecompressWrongLen(comp: CertCompressor, decomp: CertDecompressor) {
    val original = MutableList(2048) { 0u.toUByte() }
    val compressed = comp.compress(original.toMutableList(), CompressionLevel.Interactive).unwrap()
    println("$compressed")
    // too big
    val recovered = MutableList(original.size + 1) { 0xffu.toUByte() }
    decomp.decompress(compressed, recovered).unwrapErr()
    // too small
    val recovered1 = MutableList(original.size - 1) { 0xffu.toUByte() }
    decomp.decompress(compressed, recovered1).unwrapErr()
}

public fun testDecompressGarbage(decomp: CertDecompressor) {
    val junk = UByteArray(1024) { 0u.toUByte() }
    val recovered = MutableList(512) { 0u.toUByte() }
    decomp.decompress(junk, recovered).unwrapErr()
}

public class CompressInlineTests {
    @kotlin.test.Test
    public fun testZlib() {
        testCompressor(ZLIB_COMPRESSOR, ZLIB_DECOMPRESSOR)
    }

    @kotlin.test.Test
    public fun testBrotli() {
        testCompressor(BROTLI_COMPRESSOR, BROTLI_DECOMPRESSOR)
    }

    @kotlin.test.Test
    public fun testCacheEvictsLru() {
        open class RequireCompress(
            public var field0: CertCompressor,
            public var field1: AtomicBool,
            public var field2: Boolean,
        ) : CertCompressor {
            public override fun compress(input: List<UByte>, level: CompressionLevel): Result<List<UByte>, CompressionFailed> {
                this.field1.store(true, Ordering.SeqCst)
                return this.field0.compress(input, level)
            }

            public override fun algorithm(): CertificateCompressionAlgorithm = this.field0.algorithm()

            public open fun drop() {
                check(this.field1.load(Ordering.SeqCst) == this.field2)
            }
        }
        val cache = CompressionCache.default()
        val cert = CertificateDer.from(mutableListOf(1))
        val cert1 = CertificatePayloadTls13.new(listOf(cert).intoIter(), "1".encodeToByteArray())
        val cert2 = CertificatePayloadTls13.new(listOf(cert).intoIter(), "2".encodeToByteArray())
        val cert3 = CertificatePayloadTls13.new(listOf(cert).intoIter(), "3".encodeToByteArray())
        val cert4 = CertificatePayloadTls13.new(listOf(cert).intoIter(), "4".encodeToByteArray())
        // insert zlib (1), (2), (3), (4)
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), true), cert1).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), true), cert2).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), true), cert3).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), true), cert4).unwrap()
        // -- now full
        // insert brotli (1) evicts zlib (1)
        cache.compressionFor(RequireCompress(BROTLI_COMPRESSOR, AtomicBool.default(), true), cert4).unwrap()
        // now zlib (2), (3), (4) and brotli (4) exist
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert2).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert3).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert4).unwrap()
        cache.compressionFor(RequireCompress(BROTLI_COMPRESSOR, AtomicBool.default(), false), cert4).unwrap()
        // insert zlib (1) requires re-compression & evicts zlib (2)
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), true), cert1).unwrap()
        // now zlib (1), (3), (4) and brotli (4) exist
        // query zlib (4), (3), (1) to demonstrate LRU tracks usage rather than insertion
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert4).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert3).unwrap()
        cache.compressionFor(RequireCompress(ZLIB_COMPRESSOR, AtomicBool.default(), false), cert1).unwrap()
        // now brotli (4), zlib (4), (3), (1)
        // insert brotli (1) evicting brotli (4)
        cache.compressionFor(RequireCompress(BROTLI_COMPRESSOR, AtomicBool.default(), true), cert1).unwrap()
        // verify brotli (4) disappeared
        cache.compressionFor(RequireCompress(BROTLI_COMPRESSOR, AtomicBool.default(), true), cert4).unwrap()
    }
}
