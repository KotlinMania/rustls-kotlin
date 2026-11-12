// port-lint: source crypto/ring/sign.rs
// Copyright 2015, 2017 Brian Smith.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
// OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
// CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
package io.github.kotlinmania.rustls.crypto.ring.sign

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.crypto.signer.Signer
import io.github.kotlinmania.rustls.crypto.signer.SigningKey
import io.github.kotlinmania.rustls.crypto.signer.publicKeyToSpki
import io.github.kotlinmania.rustls.enums.SignatureAlgorithm
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustlspkitypes.ED25519
import io.github.kotlinmania.rustlspkitypes.PrivatePkcs8KeyDer
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.zeroize.zeroize

/**
 * Parse `der` as any EdDSA key type, returning the first which works.
 *
 * Note that, at the time of writing, Ed25519 does not have wide support
 * in browsers.  It is also not supported by the WebPKI, because the
 * CA/Browser Forum Baseline Requirements do not support it for publicly
 * trusted certificates.
 */

public fun anyEddsaType(der: PrivatePkcs8KeyDer): Result<SigningKey> = Ed25519SigningKey.new(der, SignatureScheme.Ed25519)

/**
 * A SigningKey that uses exactly one TLS-level SignatureScheme
 * and one ring-level signature::SigningAlgorithm.
 *
 * Compare this to RsaSigningKey, which for a particular key is
 * willing to sign with several algorithms.  This is quite poor
 * cryptography practice, but is necessary because a given RSA key
 * is expected to work in TLS1.2 (PKCS#1 signatures) and TLS1.3
 * (PSS signatures) -- nobody is willing to obtain certificates for
 * different protocol versions.
 *
 * Currently this is only implemented for Ed25519 keys.
 */
private class Ed25519SigningKey private constructor(
    private val key: io.github.kotlinmania.ed25519dalek.SigningKey,
    private val scheme: SignatureScheme,
) : SigningKey {
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "signing key has been closed" }
    }
    override fun close() {
        if (!closed) {
            closed = true
            key.close()
        }
    }

    public override fun chooseScheme(offered: List<SignatureScheme>): Signer? {
        ensureOpen()
        return if (offered.contains(scheme)) Ed25519Signer(cloneKey(key), scheme) else null
    }

    public override fun publicKey(): SubjectPublicKeyInfoDer {
        ensureOpen()
        return publicKeyToSpki(ED25519, key.verifyingKey().asBytes())
    }

    public override fun algorithm(): SignatureAlgorithm {
        ensureOpen()
        return scheme.algorithm()
    }

    public override fun toString(): String = "Ed25519SigningKey { algorithm: ${StringBuilder().also { algorithm().fmt(it) }} }"

    public companion object {
        /**
         * Make a new `Ed25519SigningKey` from a DER encoding in PKCS#8 format,
         * expecting a key usable with precisely the given signature scheme.
         */

        fun new(der: PrivatePkcs8KeyDer, scheme: SignatureScheme): Result<SigningKey> =
            try {
                Result.success(Ed25519SigningKey(parseEd25519Pkcs8(der.secretPkcs8Der()), scheme))
            } catch (error: KeyRejected) {
                Result.failure(Error.General("failed to parse Ed25519 private key: $error"))
            }
    }
}

private class Ed25519Signer(
    private val key: io.github.kotlinmania.ed25519dalek.SigningKey,
    private val selectedScheme: SignatureScheme,
) : Signer {
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "signer has been closed" }
    }
    override fun close() {
        if (!closed) {
            closed = true
            key.close()
        }
    }

    public override fun sign(message: List<UByte>): Result<List<UByte>> {
        ensureOpen()
        return Result.success(key.sign(message.map { it.toByte() }.toByteArray()).toBytes().map { it.toUByte() })
    }

    public override fun scheme(): SignatureScheme {
        ensureOpen()
        return selectedScheme
    }

    public override fun toString(): String = "Ed25519Signer { scheme: ${StringBuilder().also { scheme().fmt(it) }} }"
}

private fun cloneKey(key: io.github.kotlinmania.ed25519dalek.SigningKey): io.github.kotlinmania.ed25519dalek.SigningKey {
    val seed = key.toBytes()
    try {
        return io.github.kotlinmania.ed25519dalek.SigningKey
            .fromBytes(seed)
    } finally {
        seed.zeroize()
    }
}
private class KeyRejected(
    private val reason: String,
) : Exception(reason) {
    override fun toString(): String = reason
}
private fun rejected(reason: String = "InvalidEncoding"): Nothing = throw KeyRejected(reason)

private fun parseEd25519Pkcs8(bytes: ByteArray): io.github.kotlinmania.ed25519dalek.SigningKey {
    val outer = DerReader(bytes, 0, bytes.size)
    val input = outer.value(0x30)
    val version = input.smallNonnegativeInteger()
    // Check unsupported versions, then the algorithm, then algorithm-specific version restrictions.
    if (version > 1) rejected("VersionNotSupported")
    if (!input.value(0x30).matches(ED25519.asRef())) rejected("WrongAlgorithm")
    val privateKey = input.value(0x04)
    // Ignore any attributes that are present.
    if (input.peek(0xa0)) input.value(0xa0)
    val publicKey =
        if (version == 1) {
            if (input.atEnd()) rejected("PublicKeyIsMissing")
            if (input.peek(0xa1)) {
                val legacy = input.value(0xa1)
                val key = legacy.bitString(0x03)
                legacy.requireEnd()
                key
            } else {
                input.bitString(0x81)
            }
        } else {
            null
        }
    input.requireEnd()
    outer.requireEnd()
    val seed = privateKey.value(0x04)
    privateKey.requireEnd()
    if (seed.size() != 32) rejected()
    val ownedSeed = seed.copyBytes()
    val key =
        try {
            io.github.kotlinmania.ed25519dalek.SigningKey
                .fromBytes(ownedSeed)
        } finally {
            ownedSeed.zeroize()
        }
    try {
        if (publicKey != null && !publicKey.matches(key.verifyingKey().asBytes())) {
            if (publicKey.size() != 32) rejected() else rejected("InconsistentComponents")
        }
        return key
    } catch (error: Throwable) {
        key.close()
        throw error
    }
}
private class DerReader(
    private val bytes: ByteArray,
    private var position: Int,
    private val end: Int,
) {
    fun atEnd(): Boolean = position == end
    fun requireEnd() {
        if (!atEnd()) rejected()
    }
    fun peek(tag: Int): Boolean = position < end && (bytes[position].toInt() and 255) == tag
    fun size(): Int = end - position
    fun copyBytes(): ByteArray = bytes.copyOfRange(position, end)
    fun matches(other: ByteArray): Boolean {
        if (other.size != size()) return false
        for (i in other.indices) if (bytes[position + i] != other[i]) return false
        return true
    }
    private fun byte(): Int {
        if (position == end) rejected()
        return bytes[position++].toInt() and 255
    }
    fun value(expectedTag: Int): DerReader {
        val tag = byte()
        if (tag and 31 == 31) rejected()
        val length =
            when (val n = byte()) {
                in 0..127 -> n
                0x81 -> byte().also { if (it < 128) rejected() }
                0x82 -> ((byte() shl 8) or byte()).also { if (it < 256) rejected() }
                else -> rejected()
            }
        if (length > end - position) rejected()
        val result = DerReader(bytes, position, position + length)
        position += length
        if (tag != expectedTag) rejected()
        return result
    }
    fun bitString(tag: Int): DerReader {
        val value = value(tag)
        if (value.byte() != 0) rejected()
        return value
    }
    fun smallNonnegativeInteger(): Int {
        val integer = value(0x02)
        val first = integer.byte()
        if (first == 0 && !integer.atEnd()) {
            val second = integer.byte()
            if (second and 128 == 0) rejected()
            integer.requireEnd()
            return second
        }
        if (first and 128 != 0) rejected()
        integer.requireEnd()
        return first
    }
}
