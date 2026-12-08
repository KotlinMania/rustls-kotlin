// port-lint: source msgs/base.rs
package io.github.kotlinmania.rustls.msgs.base

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.U24

/**
 * An externally length'd payload
 */
public sealed class Payload : Codec<Payload> {
    public data class Borrowed(public var value: List<UByte>) : Payload()
    public data class Owned(public var value: List<UByte>) : Payload()

    public fun rustEquals(other: Payload): Boolean = this == other

    public override fun encode(bytes: MutableList<UByte>) {
        bytes.addAll(this.bytes())
    }

    public open fun bytes(): List<UByte> =
        when (this) {
            is Borrowed -> {
                val (bytes) = this as Borrowed
                bytes
            }
            is Owned -> {
                val (bytes1) = this as Owned
                bytes1
            }
        }

    public open fun intoOwned(): Payload = Payload.Owned(this.intoVec())

    public open fun intoVec(): List<UByte> =
        when (this) {
            is Borrowed -> {
                val (bytes) = this as Borrowed
                bytes.toMutableList()
            }
            is Owned -> {
                val (bytes1) = this as Owned
                bytes1
            }
        }

    public open fun fmt(f: StringBuilder) {
        hex(f, this.bytes())
    }

    public companion object {
        public fun read(r: Reader): Result<Payload, InvalidMessage> = Result.Ok<Payload, InvalidMessage>(Payload.read(r))

        public fun new(bytes: Any): Payload = Payload.Owned(bytes.into())

        public fun empty(): Payload = Payload.Borrowed(listOf())
    }
}

public fun CertificateDer.encode(bytes: MutableList<UByte>) {
    U24(this.asRef().len().toUInt()).encode(bytes)
    bytes.extend(this.asRef())
}

public fun codecReadCertificateDer(r: Reader): Result<CertificateDer, InvalidMessage> {
    val len = (when (val tryResult = U24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateDer, InvalidMessage>(tryResult.errValue()) }.first).toInt()
    val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateDer, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
    val body = sub.rest()
    return Result.Ok<CertificateDer, InvalidMessage>(CertificateDer.from(body))
}

/**
 * An arbitrary, unknown-content, u24-length-prefixed payload
 */
public open class PayloadU24(
    public var value: Payload,
) : Codec<PayloadU24> {
    public var field0: Payload
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): PayloadU24 = PayloadU24(value)

    public open fun intoOwned(): PayloadU24 = PayloadU24(this.value.intoOwned())

    public override fun encode(bytes: MutableList<UByte>) {
        val inner = this.value.bytes()
        U24(inner.size.toUInt()).encode(bytes)
        bytes.addAll(inner)
    }

    public open fun fmt(f: StringBuilder) {
        this.value.fmt(f)
    }

    public companion object {
        public fun read(r: Reader): Result<PayloadU24, InvalidMessage> {
            val len = (when (val tryResult = U24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU24, InvalidMessage>(tryResult.errValue()) }.first).toInt()
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU24, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            return Result.Ok<PayloadU24, InvalidMessage>(PayloadU24(Payload.read(sub)))
        }
    }
}

/**
 * An arbitrary, unknown-content, u16-length-prefixed payload
 *
 * The `C` type parameter controls whether decoded values may
 * be empty.
 */
public open class PayloadU16<C : Cardinality>(
    public var field0: List<UByte>,
    public var field1: Unit,
) : Codec<PayloadU16<C>> {
    public open fun clone(): PayloadU16<C> = PayloadU16(field0, field1)

    public override fun encode(bytes: MutableList<UByte>) {
        check(this.field0.size >= C.MIN)
        (this.field0.size.toUShort()).encode(bytes)
        bytes.addAll(this.field0)
    }

    public open fun fmt(f: StringBuilder) {
        hex(f, this.field0)
    }

    public companion object {
        public fun <C : Cardinality> new(bytes: List<UByte>): PayloadU16<C> {
            check(bytes.size >= C.MIN)
            return PayloadU16(bytes, Unit)
        }

        public fun <C : Cardinality> read(r: Reader): Result<PayloadU16<C>, InvalidMessage> {
            val len = (when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU16<C>, InvalidMessage>(tryResult.errValue()) }).toInt()
            if (len < C.MIN) {
                return Result.Err<PayloadU16<C>, InvalidMessage>(InvalidMessage.IllegalEmptyValue)
            }
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU16<C>, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            val body = sub.rest().toVec()
            return Result.Ok<PayloadU16<C>, InvalidMessage>(PayloadU16(body, Unit))
        }
    }
}

public fun PayloadU16.Companion.empty(): PayloadU16<MaybeEmpty> = PayloadU16.new(mutableListOf())

/**
 * An arbitrary, unknown-content, u8-length-prefixed payload
 *
 * `C` controls the minimum length accepted when decoding.
 */
public open class PayloadU8<C : Cardinality>(
    public var field0: List<UByte>,
    public var field1: Unit,
) : Codec<PayloadU8<C>>, Zeroize {
    public open fun clone(): PayloadU8<C> = PayloadU8(field0, field1)

    public override fun encode(bytes: MutableList<UByte>) {
        check(this.field0.size >= C.MIN)
        (this.field0.size.toUByte()).encode(bytes)
        bytes.addAll(this.field0)
    }

    public open fun zeroize() {
        this.field0.zeroize()
    }

    public open fun fmt(f: StringBuilder) {
        hex(f, this.field0)
    }

    public companion object {
        public fun <C : Cardinality> encodeSlice(slice: List<UByte>, bytes: MutableList<UByte>) {
            (slice.size.toUByte()).encode(bytes)
            bytes.addAll(slice)
        }

        public fun <C : Cardinality> new(bytes: List<UByte>): PayloadU8<C> {
            check(bytes.size >= C.MIN)
            return PayloadU8(bytes, Unit)
        }

        public fun <C : Cardinality> read(r: Reader): Result<PayloadU8<C>, InvalidMessage> {
            val len = (when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU8<C>, InvalidMessage>(tryResult.errValue()) }).toInt()
            if (len < C.MIN) {
                return Result.Err<PayloadU8<C>, InvalidMessage>(InvalidMessage.IllegalEmptyValue)
            }
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<PayloadU8<C>, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            val body = sub.rest().toVec()
            return Result.Ok<PayloadU8<C>, InvalidMessage>(PayloadU8(body, Unit))
        }
    }
}

public fun PayloadU8.Companion.empty(): PayloadU8<MaybeEmpty> = PayloadU8(mutableListOf(), Unit)

public interface Cardinality {
    public val MIN: Int
}

public open class MaybeEmpty : Cardinality {
    public open fun clone(): MaybeEmpty = MaybeEmpty()

    public companion object {
        public val MIN: Int = 0
    }
}

public open class NonEmpty : Cardinality {
    public open fun clone(): NonEmpty = NonEmpty()

    public companion object {
        public val MIN: Int = 1
    }
}

// Format an iterator of u8 into a hex string
public fun hex(f: StringBuilder, payload: Any) {
    for (b in payload) {
        f.append("$b")
    }
}
