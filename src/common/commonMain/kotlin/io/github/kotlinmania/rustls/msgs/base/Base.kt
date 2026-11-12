// port-lint: source msgs/base.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.base

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.U24
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.codecUShort
import io.github.kotlinmania.rustls.msgs.codec.encode
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.zeroize

/**
 * An externally length'd payload
 */
public sealed class Payload : Codec {
    public data class Borrowed(
        public val value: List<UByte>,
    ) : Payload()
    public class Owned private constructor(
        storage: ByteArray,
    ) : Payload() {
        internal val ownedBytes: ByteSlice = ByteSlice.from(storage)
        public constructor(value: List<UByte>) : this(value.map { it.toByte() }.toByteArray())
        public val value: List<UByte> get() = ownedBytes
        public operator fun component1(): List<UByte> = value
        public fun copy(value: List<UByte> = this.value): Owned = Owned(value)
        public override fun equals(other: Any?): Boolean = other is Owned && value == other.value
        public override fun hashCode(): Int = value.hashCode()
        internal companion object {
            /** Transfer owned primitive byte storage; the caller must not reuse it. */
            internal fun fromOwnedBytes(bytes: ByteArray): Owned = Owned(bytes)
        }
    }

    public fun clone(): Payload =
        when (this) {
            is Payload.Borrowed -> {
                val (self0) = this
                Payload.Borrowed(self0)
            }
            is Payload.Owned -> {
                val (self01) = this
                Payload.Owned(self01)
            }
        }

    public fun eq(other: Payload): Boolean = this == other

    public override fun encode(bytes: MutableList<UByte>) {
        bytes.addAll(this.bytes())
    }

    public fun bytes(): List<UByte> =
        when (this) {
            is Borrowed -> {
                val (bytes) = this
                bytes
            }
            is Owned -> {
                val (bytes1) = this
                bytes1
            }
        }

    public fun intoOwned(): Payload =
        when (this) {
            is Owned -> this
            is Borrowed -> Owned(value)
        }

    public fun intoVec(): List<UByte> =
        when (this) {
            is Borrowed -> {
                val (bytes) = this
                bytes.toList()
            }
            is Owned -> {
                val (bytes1) = this
                bytes1
            }
        }

    public fun fmt(f: StringBuilder) {
        hex(f, this.bytes())
    }

    final override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public companion object {
        public val codec: CodecReader<Payload> =
            object : CodecReader<Payload> {
                override fun read(r: Reader): Result<Payload> = Result.success(Payload.read(r))
            }
        public fun read(r: Reader): Payload = Payload.Borrowed(r.rest())

        public fun new(bytes: List<UByte>): Payload = Payload.Owned(bytes)

        public fun empty(): Payload = Payload.Borrowed(listOf())
    }
}

public fun CertificateDer.encode(bytes: MutableList<UByte>) {
    val data = asRef()
    U24(data.size.toUInt()).encode(bytes)
    bytes.addAll(data.map { it.toUByte() })
}

public fun codecCertificateDer(r: Reader): Result<CertificateDer> {
    val len = (U24.read(r).getOrElse { return Result.failure(it) }.value).toInt()
    var sub = r.sub(len).getOrElse { return Result.failure(it) }
    val body = sub.rest()
    return Result.success(CertificateDer.from(body.map { it.toByte() }.toByteArray()))
}

/**
 * An arbitrary, unknown-content, u24-length-prefixed payload
 */
internal data class PayloadU24(
    internal val value: Payload,
) : Codec {
    public fun clone(): PayloadU24 = PayloadU24(this.value.clone())

    public fun eq(other: PayloadU24): Boolean = this.value == other.value

    internal fun intoOwned(): PayloadU24 = PayloadU24(this.value.intoOwned())

    public override fun encode(bytes: MutableList<UByte>) {
        val inner = this.value.bytes()
        U24(inner.size.toUInt()).encode(bytes)
        bytes.addAll(inner)
    }

    public fun fmt(f: StringBuilder) {
        this.value.fmt(f)
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public companion object : CodecReader<PayloadU24> {
        public override fun read(r: Reader): Result<PayloadU24> {
            val len = (U24.read(r).getOrElse { return Result.failure(it) }.value).toInt()
            var sub = r.sub(len).getOrElse { return Result.failure(it) }
            return Result.success(PayloadU24(Payload.read(sub)))
        }
    }
}

/**
 * An arbitrary, unknown-content, u16-length-prefixed payload
 *
 * The `C` type parameter controls whether decoded values may
 * be empty.
 */
public class PayloadU16<C : Cardinality> private constructor(
    private var storage: UByteArray,
    private val cardinality: C,
) : Codec {
    internal val value: List<UByte> get() = storage.asList()

    public fun clone(): PayloadU16<C> = PayloadU16(storage.copyOf(), cardinality)

    public fun eq(other: PayloadU16<C>): Boolean = storage.contentEquals(other.storage)
    override fun equals(other: Any?): Boolean = other is PayloadU16<*> && storage.contentEquals(other.storage)
    override fun hashCode(): Int = storage.contentHashCode()

    public override fun encode(bytes: MutableList<UByte>) {
        check(storage.size >= cardinality.min)
        storage.size.toUShort().encode(bytes)
        bytes.addAll(storage.asList())
    }

    public fun fmt(f: StringBuilder) {
        hex(f, storage.asList())
    }
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public companion object : CodecReader<PayloadU16<MaybeEmpty>> {
        public fun <C : Cardinality> new(bytes: List<UByte>, cardinality: C): PayloadU16<C> {
            require(cardinality.min >= 0)
            check(bytes.size >= cardinality.min)
            return PayloadU16(bytes.toUByteArray(), cardinality)
        }

        public fun new(bytes: List<UByte>): PayloadU16<MaybeEmpty> = new(bytes, MaybeEmpty)

        internal fun empty(): PayloadU16<MaybeEmpty> = new(emptyList(), MaybeEmpty)

        public fun <C : Cardinality> read(r: Reader, cardinality: C): Result<PayloadU16<C>> {
            require(cardinality.min >= 0)
            val len = codecUShort(r).getOrElse { return Result.failure(it) }.toInt()
            if (len < cardinality.min) return Result.failure(InvalidMessage.IllegalEmptyValue)
            val sub = r.sub(len).getOrElse { return Result.failure(it) }
            return Result.success(PayloadU16(sub.rest().toUByteArray(), cardinality))
        }

        public override fun read(r: Reader): Result<PayloadU16<MaybeEmpty>> = read(r, MaybeEmpty)
    }
}

/**
 * An arbitrary, unknown-content, u8-length-prefixed payload
 *
 * `C` controls the minimum length accepted when decoding.
 */
internal class PayloadU8<C : Cardinality> private constructor(
    private var storage: UByteArray,
    private val cardinality: C,
) : Codec,
    Zeroize {
    internal val value: List<UByte> get() = storage.asList()

    public fun clone(): PayloadU8<C> = PayloadU8(storage.copyOf(), cardinality)

    public fun eq(other: PayloadU8<C>): Boolean = storage.contentEquals(other.storage)
    override fun equals(other: Any?): Boolean = other is PayloadU8<*> && storage.contentEquals(other.storage)
    override fun hashCode(): Int = storage.contentHashCode()

    public override fun encode(bytes: MutableList<UByte>) {
        check(storage.size >= cardinality.min)
        storage.size.toUByte().encode(bytes)
        bytes.addAll(storage.asList())
    }
    public override fun zeroize() {
        storage.zeroize()
        storage = ubyteArrayOf()
    }

    public fun fmt(f: StringBuilder) {
        hex(f, storage.asList())
    }
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public companion object : CodecReader<PayloadU8<MaybeEmpty>> {
        internal fun encodeSlice(slice: List<UByte>, bytes: MutableList<UByte>) {
            slice.size.toUByte().encode(bytes)
            bytes.addAll(slice)
        }

        public fun <C : Cardinality> new(bytes: List<UByte>, cardinality: C): PayloadU8<C> {
            require(cardinality.min >= 0)
            check(bytes.size >= cardinality.min)
            return PayloadU8(bytes.toUByteArray(), cardinality)
        }

        public fun new(bytes: List<UByte>): PayloadU8<MaybeEmpty> = new(bytes, MaybeEmpty)

        internal fun empty(): PayloadU8<MaybeEmpty> = new(emptyList(), MaybeEmpty)

        public fun <C : Cardinality> read(r: Reader, cardinality: C): Result<PayloadU8<C>> {
            require(cardinality.min >= 0)
            val len = codecUByte(r).getOrElse { return Result.failure(it) }.toInt()
            if (len < cardinality.min) return Result.failure(InvalidMessage.IllegalEmptyValue)
            val sub = r.sub(len).getOrElse { return Result.failure(it) }
            return Result.success(PayloadU8(sub.rest().toUByteArray(), cardinality))
        }

        public override fun read(r: Reader): Result<PayloadU8<MaybeEmpty>> = read(r, MaybeEmpty)
    }
}

public interface Cardinality {
    public val min: Int
}

public data object MaybeEmpty : Cardinality {
    override val min: Int = 0
}

public data object NonEmpty : Cardinality {
    override val min: Int = 1
}

internal fun hex(f: StringBuilder, payload: Iterable<UByte>) {
    for (b in payload) f.append(b.toString(16).padStart(2, '0'))
}

/**
 * Concrete nonempty specialization of the u16-length-prefixed payload.
 *
 * Keeps the cardinality invariant explicit at Swift-exported API boundaries.
 * Storage, ownership, wire encoding and decoding follow [PayloadU16].
 */
public class NonEmptyPayloadU16 private constructor(
    private val payload: PayloadU16<NonEmpty>,
) : Codec {
    internal val value: List<UByte> get() = payload.value
    public fun clone(): NonEmptyPayloadU16 = NonEmptyPayloadU16(payload.clone())
    public fun eq(other: NonEmptyPayloadU16): Boolean = payload.eq(other.payload)
    public override fun equals(other: Any?): Boolean = other is NonEmptyPayloadU16 && eq(other)
    public override fun hashCode(): Int = payload.hashCode()
    public override fun encode(bytes: MutableList<UByte>) {
        payload.encode(bytes)
    }
    public fun fmt(f: StringBuilder) {
        payload.fmt(f)
    }
    public override fun toString(): String = payload.toString()
    public companion object : CodecReader<NonEmptyPayloadU16> {
        public fun new(bytes: List<UByte>): NonEmptyPayloadU16 = NonEmptyPayloadU16(PayloadU16.new(bytes, NonEmpty))
        public override fun read(r: Reader): Result<NonEmptyPayloadU16> = PayloadU16.read(r, NonEmpty).map { NonEmptyPayloadU16(it) }
    }
}

/**
 * Concrete possibly empty specialization of the u16-length-prefixed payload.
 *
 * Keeps the cardinality invariant explicit at Swift-exported API boundaries.
 * Storage, ownership, wire encoding and decoding follow [PayloadU16].
 */
public class MaybeEmptyPayloadU16 private constructor(
    private val payload: PayloadU16<MaybeEmpty>,
) : Codec {
    internal val value: List<UByte> get() = payload.value
    public fun clone(): MaybeEmptyPayloadU16 = MaybeEmptyPayloadU16(payload.clone())
    public fun eq(other: MaybeEmptyPayloadU16): Boolean = payload.eq(other.payload)
    public override fun equals(other: Any?): Boolean = other is MaybeEmptyPayloadU16 && eq(other)
    public override fun hashCode(): Int = payload.hashCode()
    public override fun encode(bytes: MutableList<UByte>) {
        payload.encode(bytes)
    }
    public fun fmt(f: StringBuilder) {
        payload.fmt(f)
    }
    public override fun toString(): String = payload.toString()
    public companion object : CodecReader<MaybeEmptyPayloadU16> {
        public fun new(bytes: List<UByte>): MaybeEmptyPayloadU16 = MaybeEmptyPayloadU16(PayloadU16.new(bytes, MaybeEmpty))
        public override fun read(r: Reader): Result<MaybeEmptyPayloadU16> = PayloadU16.read(r, MaybeEmpty).map { MaybeEmptyPayloadU16(it) }
    }
}
