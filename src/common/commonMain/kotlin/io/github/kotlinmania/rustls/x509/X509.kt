// port-lint: source x509.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.x509

/**
 * Prepend stuff to `bytes` to put it in a DER SEQUENCE.
 */
internal fun wrapInSequence(bytes: ByteArray): ByteArray = asn1Wrap(DER_SEQUENCE_TAG, bytes, byteArrayOf())

/**
 * Prepend stuff to `bytesA` + `bytesB` to put it in a DER SEQUENCE.
 */
internal fun wrapConcatInSequence(bytesA: ByteArray, bytesB: ByteArray): ByteArray = asn1Wrap(DER_SEQUENCE_TAG, bytesA, bytesB)

/**
 * Prepend stuff to `bytes` to put it in a DER BIT STRING.
 */
internal fun wrapInBitString(bytes: ByteArray): ByteArray = asn1Wrap(DER_BIT_STRING_TAG, byteArrayOf(0), bytes)

/**
 * Prepend stuff to `bytes` to put it in a DER OCTET STRING.
 */
internal fun wrapInOctetString(bytes: ByteArray): ByteArray = asn1Wrap(DER_OCTET_STRING_TAG, bytes, byteArrayOf())

private fun asn1Wrap(tag: UByte, bytesA: ByteArray, bytesB: ByteArray): ByteArray {
    val length = bytesA.size.toLong() + bytesB.size.toLong()
    require(length <= Int.MAX_VALUE - 6L) { "DER encoding exceeds Kotlin byte-array capacity" }
    val len = length.toInt()
    return if (len <= 0x7f) {
        // Short form
        val ret = ByteArray(2 + len)
        ret[0] = tag.toByte()
        ret[1] = len.toByte()
        bytesA.copyInto(ret, 2)
        bytesB.copyInto(ret, 2 + bytesA.size)
        ret
    } else {
        // Long form
        val size = ByteArray(4) { index -> (len ushr (24 - index * 8)).toByte() }
        val leadingZeroBytes = size.indexOfFirst { it != 0.toByte() }.let { if (it < 0) size.size else it }
        check(leadingZeroBytes < size.size)
        val encodedBytes = size.size - leadingZeroBytes
        val ret = ByteArray(2 + encodedBytes + len)
        ret[0] = tag.toByte()
        ret[1] = (0x80 + encodedBytes).toByte()
        size.copyInto(ret, 2, leadingZeroBytes)
        bytesA.copyInto(ret, 2 + encodedBytes)
        bytesB.copyInto(ret, 2 + encodedBytes + bytesA.size)
        ret
    }
}

private val DER_SEQUENCE_TAG: UByte = 0x30u

private val DER_BIT_STRING_TAG: UByte = 0x03u

private val DER_OCTET_STRING_TAG: UByte = 0x04u
