@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionRandoms
import io.github.kotlinmania.rustls.crypto.ActiveKeyExchange
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.UnsupportedOperationError
import io.github.kotlinmania.rustls.crypto.cipher.fromError
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.zeroize.zeroize

/**
 * TLS1.2 per-connection keying material
 */
internal class ConnectionSecrets private constructor(
    internal var randoms: ConnectionRandoms,
    private val selectedSuite: Tls12CipherSuite,
    private val master: ByteArray,
) : AutoCloseable {
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "TLS1.2 connection secrets have been closed" }
    }

    /** Make a cipher pair based on the selected ciphersuite and session secrets. */
    internal fun makeCipherPair(side: Side): MessageCipherPair {
        ensureOpen()
        val block = makeKeyBlock()
        var pendingDecrypter: MessageDecrypter? = null
        try {
            val shape = selectedSuite.aeadAlg.keyBlockShape()
            val slices = splitKeyBlock(block, shape.encKeyLen, shape.fixedIvLen)
            val writeKey = if (side == Side.Client) slices.clientKey else slices.serverKey
            val readKey = if (side == Side.Client) slices.serverKey else slices.clientKey
            val writeIv = if (side == Side.Client) slices.clientIv else slices.serverIv
            val readIv = if (side == Side.Client) slices.serverIv else slices.clientIv
            val read = AeadKey.new(readKey)
            val decrypter =
                try {
                    selectedSuite.aeadAlg.decrypter(read, readIv.toList())
                } catch (error: Throwable) {
                    read.close()
                    throw error
                }
            pendingDecrypter = decrypter
            val write = AeadKey.new(writeKey)
            val encrypter =
                try {
                    selectedSuite.aeadAlg.encrypter(write, writeIv.toList(), slices.extra.toList())
                } catch (error: Throwable) {
                    write.close()
                    throw error
                }
            val pair = MessageCipherPair(decrypter, encrypter)
            pendingDecrypter = null
            return pair
        } finally {
            try {
                pendingDecrypter?.close()
            } finally {
                block.zeroize()
            }
        }
    }
    private fun makeKeyBlock(): ByteArray {
        ensureOpen()
        val shape = selectedSuite.aeadAlg.keyBlockShape()
        val size = (shape.encKeyLen.toLong() + shape.fixedIvLen) * 2 + shape.explicitNonceLen
        require(size <= Int.MAX_VALUE)
        val out = ByteArray(size.toInt())
        // Opposite random order to master-secret derivation, as specified by TLS1.2.
        val seed = joinRandoms(randoms.server, randoms.client)
        try {
            selectedSuite.prfProvider.forSecret(out, master.asUByteArray().asList(), ascii("key expansion"), seed.asList())
        } catch (error: Throwable) {
            out.zeroize()
            throw error
        }
        return out
    }
    internal fun suite(): Tls12CipherSuite {
        ensureOpen()
        return selectedSuite
    }
    internal fun masterSecret(): List<UByte> {
        ensureOpen()
        return master.asUByteArray().asList()
    }
    private fun makeVerifyData(handshakeHash: Output, label: List<UByte>): ByteArray {
        ensureOpen()
        val out = ByteArray(12)
        selectedSuite.prfProvider.forSecret(out, masterSecret(), label, handshakeHash.asRef())
        return out
    }
    internal fun clientVerifyData(handshakeHash: Output): ByteArray = makeVerifyData(handshakeHash, ascii("client finished"))
    internal fun serverVerifyData(handshakeHash: Output): ByteArray = makeVerifyData(handshakeHash, ascii("server finished"))
    internal fun exportKeyingMaterial(output: ByteArray, label: List<UByte>, context: List<UByte>?) {
        ensureOpen()
        val seed = mutableListOf<UByte>()
        seed.addAll(randoms.client.asList())
        seed.addAll(randoms.server.asList())
        if (context != null) {
            require(context.size <= 0xffff)
            seed.add((context.size ushr 8).toUByte())
            seed.add(context.size.toUByte())
            seed.addAll(context)
        }
        selectedSuite.prfProvider.forSecret(output, masterSecret(), label, seed)
    }
    internal fun extractSecrets(side: Side): Result<PartiallyExtractedSecrets> {
        ensureOpen()
        val block = makeKeyBlock()
        var pending: ConnectionTrafficSecrets? = null
        try {
            val shape = selectedSuite.aeadAlg.keyBlockShape()
            val pieces = splitKeyBlock(block, shape.encKeyLen, shape.fixedIvLen)
            fun extract(key: List<UByte>, iv: List<UByte>): Result<ConnectionTrafficSecrets> {
                val ownedKey = AeadKey.new(key)
                val result =
                    try {
                        selectedSuite.aeadAlg.extractKeys(ownedKey, iv.toList(), pieces.extra.toList())
                    } catch (error: Throwable) {
                        ownedKey.close()
                        throw error
                    }
                return result.fold({ Result.success(it) }, { error ->
                    ownedKey.close()
                    Result.failure(if (error is UnsupportedOperationError) fromError(error) else error)
                })
            }
            val client = extract(pieces.clientKey, pieces.clientIv).getOrElse { return Result.failure(it) }
            pending = client
            val server = extract(pieces.serverKey, pieces.serverIv).getOrElse { return Result.failure(it) }
            val secrets = if (side == Side.Client) PartiallyExtractedSecrets(client, server) else PartiallyExtractedSecrets(server, client)
            pending = null
            return Result.success(secrets)
        } finally {
            try {
                pending?.close()
            } finally {
                block.zeroize()
            }
        }
    }
    override fun close() {
        if (!closed) {
            master.zeroize()
            closed = true
        }
    }
    internal companion object {
        internal fun fromKeyExchange(kx: ActiveKeyExchange, peerPubKey: List<UByte>, emsSeed: Output?, randoms: ConnectionRandoms, suite: Tls12CipherSuite): Result<ConnectionSecrets> {
            val result = ConnectionSecrets(randoms, suite, ByteArray(48))
            var transferred = false
            try {
                val label = if (emsSeed != null) "extended master secret" else "master secret"
                val seed = if (emsSeed != null) Seed.Ems(emsSeed) else Seed.Randoms(joinRandoms(randoms.client, randoms.server))
                kx.use { suite.prfProvider.forKeyExchange(result.master, it, peerPubKey, ascii(label), seed.asRef()).getOrElse { error -> return Result.failure(error) } }
                transferred = true
                return Result.success(result)
            } finally {
                if (!transferred) result.close()
            }
        }
        internal fun newResume(randoms: ConnectionRandoms, suite: Tls12CipherSuite, masterSecret: List<UByte>): ConnectionSecrets {
            require(masterSecret.size == 48)
            return ConnectionSecrets(randoms, suite, masterSecret.map { it.toByte() }.toByteArray())
        }
    }
}
private fun ascii(value: String): List<UByte> = value.map { it.code.toUByte() }

private class KeyBlockSlices(
    val clientKey: List<UByte>,
    val serverKey: List<UByte>,
    val clientIv: List<UByte>,
    val serverIv: List<UByte>,
    val extra: List<UByte>,
)
private fun splitKeyBlock(block: ByteArray, keyLength: Int, ivLength: Int): KeyBlockSlices {
    val bytes = block.asUByteArray().asList()
    val keyEnd = keyLength * 2
    val ivEnd = keyEnd + ivLength * 2
    return KeyBlockSlices(bytes.subList(0, keyLength), bytes.subList(keyLength, keyEnd), bytes.subList(keyEnd, keyEnd + ivLength), bytes.subList(keyEnd + ivLength, ivEnd), bytes.subList(ivEnd, bytes.size))
}

/** Owned message decrypter and encrypter produced from a TLS1.2 key block. */
internal class MessageCipherPair(
    decrypter: MessageDecrypter,
    encrypter: MessageEncrypter,
) : AutoCloseable {
    private var ownedDecrypter: MessageDecrypter? = decrypter
    private var ownedEncrypter: MessageEncrypter? = encrypter
    private var closed = false
    internal fun takeDecrypter(): MessageDecrypter {
        check(!closed)
        val value = checkNotNull(ownedDecrypter)
        ownedDecrypter = null
        return value
    }
    internal fun takeEncrypter(): MessageEncrypter {
        check(!closed)
        val value = checkNotNull(ownedEncrypter)
        ownedEncrypter = null
        return value
    }
    override fun close() {
        if (!closed) {
            closed = true
            val dec = ownedDecrypter
            val enc = ownedEncrypter
            ownedDecrypter = null
            ownedEncrypter = null
            try {
                dec?.close()
            } finally {
                enc?.close()
            }
        }
    }
}
