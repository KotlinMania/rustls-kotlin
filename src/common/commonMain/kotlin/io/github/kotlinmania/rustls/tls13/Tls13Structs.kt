@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAtMut
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.cipher.Tls13AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.quic.Algorithm
import io.github.kotlinmania.rustls.quic.Suite
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon

/**
 * A TLS 1.3 cipher suite supported by rustls.
 */
public open class Tls13CipherSuite(
    /**
     * Common cipher suite fields.
     */
    public var common: CipherSuiteCommon,
    /**
     * How to complete HKDF with the suite's hash function.
     *
     * If you have a HKDF implementation, you should directly implement the `crypto.tls13.Hkdf`
     * trait (and associated).
     *
     * If not, you can implement the [crypto.hmac.Hmac] trait (and associated), and then use
     * [crypto.tls13.HkdfUsingHmac].
     */
    public var hkdfProvider: Hkdf,
    /**
     * How to produce a [MessageDecrypter] or [MessageEncrypter]
     * from raw key material.
     */
    public var aeadAlg: Tls13AeadAlgorithm,
    /**
     * How to create QUIC header and record protection algorithms
     * for this suite.
     *
     * Provide `None` to opt out of QUIC support for this suite.  It will
     * not be offered in QUIC handshakes.
     */
    public var quic: Algorithm?,
) {
    /**
     * Can a session using suite self resume from suite prev?
     */
    public open fun canResumeFrom(prev: Tls13CipherSuite): Tls13CipherSuite? = (prev.common.hashProvider.algorithm() == this.common.hashProvider.algorithm()).thenSome(prev)

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public open fun fips(): Boolean {
        val common = this.common
        val hkdfProvider = this.hkdfProvider
        val aeadAlg = this.aeadAlg
        val quic = this.quic
        return common.fips() && hkdfProvider.fips() && aeadAlg.fips() && (quic?.let({ q -> q.fips() }) ?: true)
    }

    /**
     * Returns a `quic.Suite` for the ciphersuite, if supported.
     */
    public open fun quicSuite(): Suite? = this.quic?.let({ quic -> Suite(quic = quic, suite = this) })

    public open fun eq(other: Tls13CipherSuite): Boolean = this.common.suite == other.common.suite

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "Tls13CipherSuite").field("suite", this.common.suite).finish()
    }

    public companion object
}

public open class VerifyMessage(
    public var buf: UByteArray,
    public var used: Int,
) : AsRef<List<UByte>> {
    public open fun asRef(): List<UByte> = ((this.buf).sliceArray(0 until this.used))

    public companion object {
        public fun new(handshakeHash: Output, contextStringWith0: UByteArray): VerifyMessage {
            val used = 64 + contextStringWith0.size + handshakeHash.asRef().len()
            var buf = UByteArray(MAX_VERIFY_MSG) { 0x20u.toUByte() }
            val (spaces, context) = buf.splitAtMut(64)
            val (context1, hash) = context.splitAtMut(34)
            context1.copyFromSlice(contextStringWith0)
            run { val dstTmp0 = hash; val srcTmp0 = handshakeHash.asRef(); for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return VerifyMessage(buf = buf, used = used)
        }
    }
}
