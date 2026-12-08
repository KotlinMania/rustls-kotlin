// port-lint: source x509.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.x509

/**
 * Prepend stuff to `bytes` to put it in a DER SEQUENCE.
 */
public fun wrapInSequence(bytes: List<UByte>): List<UByte> = asn1Wrap(DER_SEQUENCE_TAG, bytes, listOf())

/**
 * Prepend stuff to `bytesA` + `bytesB` to put it in a DER SEQUENCE.
 */
public fun wrapConcatInSequence(bytesA: List<UByte>, bytesB: List<UByte>): List<UByte> = asn1Wrap(DER_SEQUENCE_TAG, bytesA, bytesB)

/**
 * Prepend stuff to `bytes` to put it in a DER BIT STRING.
 */
public fun wrapInBitString(bytes: List<UByte>): List<UByte> = asn1Wrap(DER_BIT_STRING_TAG, listOf(0u.toUByte()), bytes)

/**
 * Prepend stuff to `bytes` to put it in a DER OCTET STRING.
 */
public fun wrapInOctetString(bytes: List<UByte>): List<UByte> = asn1Wrap(DER_OCTET_STRING_TAG, bytes, listOf())

public fun asn1Wrap(tag: UByte, bytesA: List<UByte>, bytesB: List<UByte>): List<UByte> {
    val len = bytesA.size + bytesB.size
    return if (len <= 0x7f) {
        // Short form
        val ret = ArrayList<UByte>(2 + len)
        ret.add(tag)
        ret.add(len.toUByte())
        ret.addAll(bytesA)
        ret.addAll(bytesB)
        ret
    } else {
        // Long form
        val size = run { val rawBits = len.toUInt(); ubyteArrayOf((rawBits shr 24).toUByte(), (rawBits shr 16).toUByte(), (rawBits shr 8).toUByte(), rawBits.toUByte()) }
        val leadingZeroBytes = run { val optRecv0 = size.indexOfFirst({ x -> x != 0 }).takeIf { it >= 0 }; val optDefault0 = size.size; optRecv0 ?: optDefault0 }
        check(leadingZeroBytes < size.size)
        val encodedBytes = size.size - leadingZeroBytes
        val ret1 = ArrayList<UByte>(2 + encodedBytes + len)
        ret1.add(tag)
        ret1.add(0x80u.toUByte() + encodedBytes.toUByte())
        ret1.addAll(((size).sliceArray(leadingZeroBytes until size.size)))
        ret1.addAll(bytesA)
        ret1.addAll(bytesB)
        ret1
    }
}

public val DER_SEQUENCE_TAG: UByte = 0x30u.toUByte()

public val DER_BIT_STRING_TAG: UByte = 0x03u.toUByte()

public val DER_OCTET_STRING_TAG: UByte = 0x04u.toUByte()
