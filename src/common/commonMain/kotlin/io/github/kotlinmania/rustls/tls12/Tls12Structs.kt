@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.splitAt
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Tls12AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.tls12.Prf
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets

/**
 * A TLS 1.2 cipher suite supported by rustls.
 */
public open class Tls12CipherSuite(
    /**
     * Common cipher suite fields.
     */
    public var common: CipherSuiteCommon,
    /**
     * How to compute the TLS1.2 PRF for the suite's hash function.
     *
     * If you have a TLS1.2 PRF implementation, you should directly implement the [crypto.tls12.Prf] trait.
     *
     * If not, you can implement the [crypto.hmac.Hmac] trait (and associated), and then use
     * [crypto.tls12.PrfUsingHmac].
     */
    public var prfProvider: Prf,
    /**
     * How to exchange/agree keys.
     *
     * In TLS1.2, the key exchange method (eg, Elliptic Curve Diffie-Hellman with Ephemeral keys -- ECDHE)
     * is baked into the cipher suite, but the details to achieve it are negotiated separately.
     *
     * This controls how protocol messages (like the `ClientKeyExchange` message) are interpreted
     * once this cipher suite has been negotiated.
     */
    public var kx: KeyExchangeAlgorithm,
    /**
     * How to sign messages for authentication.
     *
     * This is a set of [SignatureScheme]s that are usable once this cipher suite has been
     * negotiated.
     *
     * The precise scheme used is then chosen from this set by the selected authentication key.
     */
    public var sign: List<SignatureScheme>,
    /**
     * How to produce a [MessageDecrypter] or [MessageEncrypter]
     * from raw key material.
     */
    public var aeadAlg: Tls12AeadAlgorithm,
) {
    /**
     * Resolve the set of supported [SignatureScheme]s from the
     * offered signature schemes.  If we return an empty
     * set, the handshake terminates.
     */
    public open fun resolveSigSchemes(offered: List<SignatureScheme>): List<SignatureScheme> = this.sign.filter({ pref -> offered.contains(pref) }).cloned().toMutableList()

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * This means all the constituent parts that do cryptography return `true` for `fips()`.
     */
    public open fun fips(): Boolean = this.common.fips() && this.prfProvider.fips() && this.aeadAlg.fips()

    public open fun eq(other: Tls12CipherSuite): Boolean = this.common.suite == other.common.suite

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "Tls12CipherSuite").field("suite", this.common.suite).finish()
    }

    public companion object
}

/**
 * TLS1.2 per-connection keying material
 */
public open class ConnectionSecrets(
    public var randoms: ConnectionRandoms,
    public var suite: Tls12CipherSuite,
    public var masterSecret: UByteArray,
) : AutoCloseable {
    override fun close() {
        this.drop()
    }

    /**
     * Make a `MessageCipherPair` based on the given supported ciphersuite `self.suite`,
     * and the session's `secrets`.
     */
    public open fun makeCipherPair(side: Side): MessageCipherPair {
        // Make a key block, and chop it up.
        // Note: we don't implement any ciphersuites with nonzero macKeyLen.
        val keyBlock = this.makeKeyBlock()
        val shape = this.suite.aeadAlg.keyBlockShape()
        val (clientWriteKey, keyBlock1) = keyBlock.splitAt(shape.encKeyLen)
        val (serverWriteKey, keyBlock2) = keyBlock1.splitAt(shape.encKeyLen)
        val (clientWriteIv, keyBlock3) = keyBlock2.splitAt(shape.fixedIvLen)
        val (serverWriteIv, extra) = keyBlock3.splitAt(shape.fixedIvLen)
        val (writeKey, writeIv, readKey, readIv) =
            when (side) {
                Side.Client -> listOf(clientWriteKey, clientWriteIv, serverWriteKey, serverWriteIv)
                Side.Server -> listOf(serverWriteKey, serverWriteIv, clientWriteKey, clientWriteIv)
            }
        return Pair(this.suite.aeadAlg.decrypter(AeadKey.new(readKey), readIv), this.suite.aeadAlg.encrypter(AeadKey.new(writeKey), writeIv, extra))
    }

    public open fun makeKeyBlock(): List<UByte> {
        val shape = this.suite.aeadAlg.keyBlockShape()
        val len = (shape.encKeyLen + shape.fixedIvLen) * 2 + shape.explicitNonceLen
        val out = MutableList((len).toInt()) { 0u.toUByte() }
        // NOTE: opposite order to above for no good reason.
        // Don't design security protocols on drugs, kids.
        val randoms = joinRandoms(this.randoms.server, this.randoms.client)
        this.suite.prfProvider.forSecret(out, this.masterSecret, "key expansion".encodeToByteArray(), randoms)
        return out
    }

    public open fun suite(): Tls12CipherSuite = this.suite

    public open fun masterSecret(): List<UByte> = this.masterSecret

    public open fun makeVerifyData(handshakeHash: Output, label: List<UByte>): List<UByte> {
        val out = MutableList(12) { 0u.toUByte() }
        this.suite.prfProvider.forSecret(out, this.masterSecret, label, handshakeHash.asRef())
        return out
    }

    public open fun clientVerifyData(handshakeHash: Output): List<UByte> = this.makeVerifyData(handshakeHash, "client finished".encodeToByteArray())

    public open fun serverVerifyData(handshakeHash: Output): List<UByte> = this.makeVerifyData(handshakeHash, "server finished".encodeToByteArray())

    public open fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?) {
        val randoms = mutableListOf()
        randoms.addAll(this.randoms.client)
        randoms.addAll(this.randoms.server)
        if (context != null) {
            val context1 = context
            check(context1.size <= 0xffff)
            (context1.size.toUShort()).encode(randoms)
            randoms.addAll(context1)
        }
        this.suite.prfProvider.forSecret(output, this.masterSecret, label, randoms)
    }

    public open fun extractSecrets(side: Side): Result<PartiallyExtractedSecrets, Error> {
        // Make a key block, and chop it up
        val keyBlock = this.makeKeyBlock()
        val shape = this.suite.aeadAlg.keyBlockShape()
        val (clientKey, keyBlock1) = keyBlock.splitAt(shape.encKeyLen)
        val (serverKey, keyBlock2) = keyBlock1.splitAt(shape.encKeyLen)
        val (clientIv, keyBlock3) = keyBlock2.splitAt(shape.fixedIvLen)
        val (serverIv, explicitNonce) = keyBlock3.splitAt(shape.fixedIvLen)
        val clientSecrets = when (val tryResult = this.suite.aeadAlg.extractKeys(AeadKey.new(clientKey), clientIv, explicitNonce)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PartiallyExtractedSecrets, Error>(tryResult.errValue()) }
        val serverSecrets = when (val tryResult = this.suite.aeadAlg.extractKeys(AeadKey.new(serverKey), serverIv, explicitNonce)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PartiallyExtractedSecrets, Error>(tryResult.errValue()) }
        val (tx, rx) =
            when (side) {
                Side.Client -> Pair(clientSecrets, serverSecrets)
                Side.Server -> Pair(serverSecrets, clientSecrets)
            }
        return Result.Ok<PartiallyExtractedSecrets, Error>(PartiallyExtractedSecrets(tx = tx, rx = rx))
    }

    public open fun drop() {
        this.masterSecret.zeroize()
    }

    public companion object {
        public fun fromKeyExchange(kx: ActiveKeyExchange, peerPubKey: List<UByte>, emsSeed: Output?, randoms: ConnectionRandoms, suite: Tls12CipherSuite): Result<ConnectionSecrets, Error> {
            val ret = ConnectionSecrets(randoms = randoms, suite = suite, masterSecret = UByteArray(48) { 0u.toUByte() })
            val (label, seed1) =
                when (emsSeed) {
                    null -> Pair("master secret", Seed.Randoms(joinRandoms(ret.randoms.client, ret.randoms.server)))
                    else -> {
                        val seed = emsSeed
                        Pair("extended master secret", Seed.Ems(seed))
                    }
                }
            // The API contract for forKeyExchange is that the caller guarantees `label` and `seed`
            // slice parameters are non-empty.
            // `label` is guaranteed non-empty because it's assigned from a `String` above.
            // `seed.asRef()` is guaranteed non-empty by documentation on the AsRef impl.
            when (val tryResult = ret.suite.prfProvider.forKeyExchange(ret.masterSecret, kx, peerPubKey, label.encodeToByteArray().map { it.toUByte() }, seed1.asRef())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionSecrets, Error>(tryResult.errValue()) }
            return Result.Ok<ConnectionSecrets, Error>(ret)
        }

        public fun newResume(randoms: ConnectionRandoms, suite: Tls12CipherSuite, masterSecret: List<UByte>): ConnectionSecrets {
            val ret = ConnectionSecrets(randoms = randoms, suite = suite, masterSecret = UByteArray(48) { 0u.toUByte() })
            run { val dstTmp0 = ret.masterSecret; val srcTmp0 = masterSecret; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return ret
        }
    }
}
