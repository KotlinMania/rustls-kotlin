// port-lint: source crypto/ring/quic.rs
package io.github.kotlinmania.rustls.crypto.ring.quic

import io.github.kotlinmania.rustlang.core.mem.RustMutableReference
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.Nonce
import io.github.kotlinmania.rustls.crypto.ring.Aad
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.LessSafeKey
import io.github.kotlinmania.rustls.crypto.ring.UnboundKey
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.quic.Tag

public open class HeaderProtectionKey(
    public var value: HeaderProtectionKey,
) : io.github.kotlinmania.rustls.quic.HeaderProtectionKey {
    public var field0: HeaderProtectionKey
        get() = value
        set(v) {
            value = v
        }

    public open fun xorInPlace(sample: List<UByte>, first: RustMutableReference<UByte>, packetNumber: MutableList<UByte>, masked: Boolean): Result<Unit, Error> {
        val first1 = first
        // Infallible from this point on. Before this point, `first` and
        // `packetNumber` are unchanged.
        val LONG_HEADER_FORM: UByte = 0x80u.toUByte()
        // This implements "Header Protection Application" almost verbatim.
        // <https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.1>
        val mask = when (val tryResult = this.value.newMask(sample).mapErr({ Error.General("sample of invalid length".into()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        // The `unwrap()` will not panic because `newMask` returns a
        // non-empty result.
        val (firstMask, pnMask) = mask.splitFirst().unwrap()
        // It is OK for the `mask` to be longer than `packetNumber`,
        // but a valid `packetNumber` will never be longer than `mask`.
        if (packetNumber.size > pnMask.len()) {
            return Result.Err<Unit, Error>(Error.General("packet number too long".into()))
        }
        val bits =
            when ((first1).read() and LONG_HEADER_FORM == LONG_HEADER_FORM) {
                true -> 0x0f
                // Long header: 4 bits masked
                false -> 0x1f
            }
        val firstPlain =
            when (masked) {
                // When unmasking, use the packet length bits after unmasking
                true -> (first1).read() xor (firstMask and bits)
                // When masking, use the packet length bits before masking
                false -> (first1).read()
            }
        val pnLen = (firstPlain and 0x03).toInt() + 1
        (first1).let { targetPlace -> var currentValue = targetPlace.read(); currentValue = currentValue xor (firstMask and bits); targetPlace.write(currentValue) }
        for ((dst, m) in (packetNumber.zip(pnMask)).take(pnLen)) {
            dst = dst xor m
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    public override fun encryptInPlace(sample: List<UByte>, first: RustMutableReference<UByte>, packetNumber: MutableList<UByte>): Result<Unit, Error> = this.xorInPlace(sample, first, packetNumber, false)

    public override fun decryptInPlace(sample: List<UByte>, first: RustMutableReference<UByte>, packetNumber: MutableList<UByte>): Result<Unit, Error> = this.xorInPlace(sample, first, packetNumber, true)

    public override fun sampleLen(): Int = this.value.algorithm().sampleLen()

    public companion object {
        public fun new(key: AeadKey, alg: io.github.kotlinmania.rustls.crypto.ring.quic.Algorithm): HeaderProtectionKey = HeaderProtectionKey(HeaderProtectionKey.new(alg, key.asRef()).unwrap())
    }
}

public open class PacketKey(
    /**
     * Encrypts or decrypts a packet's payload
     */
    public var key: LessSafeKey,
    /**
     * Computes unique nonces for each packet
     */
    public var iv: Iv,
    /**
     * Confidentiality limit (see [quic.PacketKey.confidentialityLimit])
     */
    public var confidentialityLimit: ULong,
    /**
     * Integrity limit (see [quic.PacketKey.integrityLimit])
     */
    public var integrityLimit: ULong,
) : io.github.kotlinmania.rustls.quic.PacketKey {
    public override fun encryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<Tag, Error> {
        val aad = Aad.from(header)
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.iv, packetNumber).value)
        val tag = when (val tryResult = this.key.sealInPlaceSeparateTag(nonce, aad, payload).mapErr({ Error.EncryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Tag, Error>(tryResult.errValue()) }
        return Result.Ok<Tag, Error>(Tag.from(tag.asRef()))
    }

    public override fun encryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<Tag, Error> {
        val aad = Aad.from(header)
        val nonce = Nonce.assumeUniqueForKey(Nonce.forPath(pathId, this.iv, packetNumber).value)
        val tag = when (val tryResult = this.key.sealInPlaceSeparateTag(nonce, aad, payload).mapErr({ Error.EncryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Tag, Error>(tryResult.errValue()) }
        return Result.Ok<Tag, Error>(Tag.from(tag.asRef()))
    }

    /**
     * Decrypt a QUIC packet
     *
     * Takes the packet `header`, which is used as the additional authenticated data, and the
     * `payload`, which includes the authentication tag.
     *
     * If the return value is `Ok`, the decrypted payload can be found in `payload`, up to the
     * length found in the return value.
     */
    public override fun decryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<List<UByte>, Error> {
        val payloadLen = payload.size
        val aad = Aad.from(header)
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.iv, packetNumber).value)
        when (val tryResult = this.key.openInPlace(nonce, aad, payload).mapErr({ Error.DecryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        val plainLen = payloadLen - this.key.algorithm().tagLen()
        return Result.Ok<List<UByte>, Error>(((payload).subList(0, plainLen)))
    }

    public override fun decryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<List<UByte>, Error> {
        val payloadLen = payload.size
        val aad = Aad.from(header)
        val nonce = Nonce.assumeUniqueForKey(Nonce.forPath(pathId, this.iv, packetNumber).value)
        when (val tryResult = this.key.openInPlace(nonce, aad, payload).mapErr({ Error.DecryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        val plainLen = payloadLen - this.key.algorithm().tagLen()
        return Result.Ok<List<UByte>, Error>(((payload).subList(0, plainLen)))
    }

    /**
     * Tag length for the underlying AEAD algorithm
     */
    public override fun tagLen(): Int = this.key.algorithm().tagLen()

    /**
     * Confidentiality limit (see [quic.PacketKey.confidentialityLimit])
     */
    public override fun confidentialityLimit(): ULong = this.confidentialityLimit

    /**
     * Integrity limit (see [quic.PacketKey.integrityLimit])
     */
    public override fun integrityLimit(): ULong = this.integrityLimit

    public companion object {
        public fun new(key: AeadKey, iv: Iv, confidentialityLimit: ULong, integrityLimit: ULong, aeadAlgorithm: Algorithm): PacketKey = PacketKey(key = LessSafeKey.new(UnboundKey.new(aeadAlgorithm, key.asRef()).unwrap()), iv = iv, confidentialityLimit = confidentialityLimit, integrityLimit = integrityLimit)
    }
}

public open class KeyBuilder(
    public var packetAlg: Algorithm,
    public var headerAlg: io.github.kotlinmania.rustls.crypto.ring.quic.Algorithm,
    public var confidentialityLimit: ULong,
    public var integrityLimit: ULong,
) : io.github.kotlinmania.rustls.quic.Algorithm {
    public override fun packetKey(key: AeadKey, iv: Iv): io.github.kotlinmania.rustls.quic.PacketKey = PacketKey.new(key, iv, this.confidentialityLimit, this.integrityLimit, this.packetAlg)

    public override fun headerProtectionKey(key: AeadKey): io.github.kotlinmania.rustls.quic.HeaderProtectionKey = HeaderProtectionKey.new(key, this.headerAlg)

    public override fun aeadKeyLen(): Int = this.packetAlg.keyLen()

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}
