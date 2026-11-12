@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustls.crypto.hash.Output

/**
 * Constructs the signature message specified in section 4.4.3 of RFC8446.
 */
internal fun constructClientVerifyMessage(handshakeHash: Output): VerifyMessage =
    VerifyMessage.new(handshakeHash, clientConstant)

/**
 * Constructs the signature message specified in section 4.4.3 of RFC8446.
 */
internal fun constructServerVerifyMessage(handshakeHash: Output): VerifyMessage =
    VerifyMessage.new(handshakeHash, serverConstant)

internal class VerifyMessage private constructor(
    private val buf: UByteArray,
    private val used: Int,
) {
    internal fun asRef(): List<UByte> = buf.asList().subList(0, used)

    internal companion object {
        internal fun new(handshakeHash: Output, contextStringWith0: UByteArray): VerifyMessage {
            require(contextStringWith0.size == 34)
            val hash = handshakeHash.asRef()
            val used = 64 + contextStringWith0.size + hash.size
            val buf = UByteArray(maxVerifyMsg) { 0x20u }
            contextStringWith0.copyInto(buf, 64)
            for (i in hash.indices) buf[64 + 34 + i] = hash[i]
            return VerifyMessage(buf, used)
        }
    }
}

private val serverConstant: UByteArray = "TLS 1.3, server CertificateVerify\u0000".encodeToByteArray().asUByteArray()
private val clientConstant: UByteArray = "TLS 1.3, client CertificateVerify\u0000".encodeToByteArray().asUByteArray()
private const val maxVerifyMsg: Int = 64 + 34 + Output.MAX_LEN
