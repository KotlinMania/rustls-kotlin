// port-lint: source crypto/ring/hmac.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.hmac

import io.github.kotlinmania.hmac.SimpleHmac
import io.github.kotlinmania.hmac.registerHasher
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.sha2.Sha256
import io.github.kotlinmania.sha2.Sha384
import io.github.kotlinmania.sha2.Sha512
import kotlin.reflect.KClass
import io.github.kotlinmania.rustls.crypto.hmac.Hmac as HmacFunction
import io.github.kotlinmania.rustls.crypto.hmac.Key as HmacKey

internal val HMAC_SHA256: Hmac = Hmac(HmacAlgorithm.SHA256)
internal val HMAC_SHA384: Hmac = Hmac(HmacAlgorithm.SHA384)
internal val HMAC_SHA512: Hmac = Hmac(HmacAlgorithm.SHA512)

internal enum class HmacAlgorithm(
    val size: Int,
) {
    SHA256(32),
    SHA384(48),
    SHA512(64),
}

internal class Hmac(
    private val algorithm: HmacAlgorithm,
) : HmacFunction {
    override fun withKey(key: List<UByte>): HmacKey {
        val bytes = key.map { it.toByte() }.toByteArray()
        return when (algorithm) {
            HmacAlgorithm.SHA256 -> KeyFactory.sha256(bytes)
            HmacAlgorithm.SHA384 -> KeyFactory.sha384(bytes)
            HmacAlgorithm.SHA512 -> KeyFactory.sha512(bytes)
        }
    }

    override fun hashOutputLen(): Int = algorithm.size

    override fun fips(): Boolean = false
}

private class Key<D : Any>(
    private val key: SimpleHmac<D>,
) : HmacKey {
    override fun signConcat(first: List<UByte>, middle: List<List<UByte>>, last: List<UByte>): Tag {
        val context = key.clone()
        context.update(first.bytes())
        for (data in middle) context.update(data.bytes())
        context.update(last.bytes())
        return Tag.new(context.finalizeFixed().asUByteArray().asList())
    }

    override fun tagLen(): Int = key.outputSize
}

private fun List<UByte>.bytes(): ByteArray = map { it.toByte() }.toByteArray()

private object KeyFactory {
    val sha256: (ByteArray) -> HmacKey =
        registeredFactory(
            Sha256::class,
            64,
            32,
            "SHA-256",
            ::Sha256,
            { hash, data -> hash.update(data) },
            { it.finalize() },
            { it.reset() },
            { Sha256.digest(it) },
        )
    val sha384: (ByteArray) -> HmacKey =
        registeredFactory(
            Sha384::class,
            128,
            48,
            "SHA-384",
            ::Sha384,
            { hash, data -> hash.update(data) },
            { it.finalize() },
            { it.reset() },
            { Sha384.digest(it) },
        )
    val sha512: (ByteArray) -> HmacKey =
        registeredFactory(
            Sha512::class,
            128,
            64,
            "SHA-512",
            ::Sha512,
            { hash, data -> hash.update(data) },
            { it.finalize() },
            { it.reset() },
            { Sha512.digest(it) },
        )
}

private fun <D : Any> registeredFactory(
    type: KClass<D>,
    blockSize: Int,
    outputSize: Int,
    name: String,
    create: () -> D,
    update: (D, ByteArray) -> Unit,
    finish: (D) -> ByteArray,
    reset: (D) -> Unit,
    digest: (ByteArray) -> ByteArray,
): (ByteArray) -> HmacKey {
    registerHasher(type, blockSize, outputSize, name, create, update, finish, reset, digest)
    return { bytes -> Key(SimpleHmac.newFromSlice(type, bytes).getOrThrow()) }
}
