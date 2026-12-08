// port-lint: source msgs/codec.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.codec

import io.github.kotlinmania.rustlang.core.cmp.max
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.error.InvalidMessage

/**
 * Wrapper over a slice of bytes that allows reading chunks from
 * with the current position state held using a cursor.
 *
 * A new reader for a sub section of the buffer can be created
 * using the `sub` function or a section of a certain length can
 * be obtained using the `take` function
 */
public open class Reader(
    /**
     * The underlying buffer storing the readers content
     */
    public var buffer: List<UByte>,
    /**
     * Stores the current reading position for the buffer
     */
    public var cursor: Int,
) {
    /**
     * Attempts to create a new Reader on a sub section of this
     * readers bytes by taking a slice of the provided `length`
     * will return None if there is not enough bytes
     */
    public open fun sub(length: Int): Result<Reader, InvalidMessage> =
        when (val matchVal = this.take(length)) {
            null -> Result.Err<Reader, InvalidMessage>(InvalidMessage.MessageTooShort)
            else -> {
                val bytes = matchVal
                Result.Ok<Reader, InvalidMessage>(Reader.init(bytes))
            }
        }

    /**
     * Borrows a slice of all the remaining bytes
     * that appear after the cursor position.
     *
     * Moves the cursor to the end of the buffer length.
     */
    public open fun rest(): List<UByte> {
        val rest = ((this.buffer).subList(this.cursor, (this.buffer).size))
        this.cursor = this.buffer.size
        return rest
    }

    /**
     * Attempts to borrow a slice of bytes from the current
     * cursor position of `length` if there is not enough
     * bytes remaining after the cursor to take the length
     * then None is returned instead.
     */
    public open fun take(length: Int): List<UByte>? {
        if (this.left() < length) {
            return null
        }
        val current = this.cursor
        this.cursor += length
        return ((this.buffer).subList(current, current + length))
    }

    /**
     * Used to check whether the reader has any content left
     * after the cursor (cursor has not reached end of buffer)
     */
    public open fun anyLeft(): Boolean = this.cursor < this.buffer.size

    public open fun expectEmpty(name: String): Result<Unit, InvalidMessage> =
        when (this.anyLeft()) {
            true -> Result.Err<Unit, InvalidMessage>(InvalidMessage.TrailingData(name))
            false -> Result.Ok<Unit, InvalidMessage>(Unit)
        }

    /**
     * Returns the cursor position which is also the number
     * of bytes that have been read from the buffer.
     */
    public open fun used(): Int = this.cursor

    /**
     * Returns the number of bytes that are still able to be
     * read (The number of remaining takes)
     */
    public open fun left(): Int = this.buffer.size - this.cursor

    public companion object {
        /**
         * Creates a new Reader of the provided `bytes` slice with
         * the initial cursor position of zero.
         */
        public fun init(bytes: List<UByte>): Reader = Reader(buffer = bytes, cursor = 0)
    }
}

/**
 * Trait for implementing encoding and decoding functionality
 * on something.
 */
public interface Codec<T> {
    /**
     * Function for encoding itself by appending itself to
     * the provided vec of bytes.
     */
    public fun encode(bytes: MutableList<UByte>)

    /**
     * Function for decoding itself from the provided reader
     * will return Some if the decoding was successful or
     * None if it was not.
     */
    public fun read(arg0: Reader): Result<T, InvalidMessage>

    /**
     * Convenience function for encoding the implementation
     * into a vec and returning it
     */
    public fun getEncoding(): List<UByte> {
        val bytes = mutableListOf<UByte>()
        this.encode(bytes)
        return bytes
    }

    /**
     * Function for wrapping a call to the read function in
     * a Reader for the slice of bytes provided
     *
     * Returns `Err(InvalidMessage.ExcessData(_))` if
     * `Self.read` does not read the entirety of `bytes`.
     */
    public fun readBytes(bytes: List<UByte>): Result<T, InvalidMessage> {
        val reader = Reader.init(bytes)
        return this.read(reader).andThen(closure@{ r ->
            when (val tryResult = reader.expectEmpty("read_bytes")) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
            Result.Ok<T, InvalidMessage>(r)
        })
    }
}

public fun UByte.encode(bytes: MutableList<UByte>) {
    bytes.add(this)
}

public fun codecReadUByte(r: Reader): Result<UByte, InvalidMessage> =
    run {
        val matchVal = r.take(1)
        when {
            matchVal != null && matchVal.size == 1 -> {
                val byte = matchVal[0]
                Result.Ok<UByte, InvalidMessage>(byte)
            }
            else -> Result.Err<UByte, InvalidMessage>(InvalidMessage.MissingData("u8"))
        }
    }

public fun putU16(v: UShort, out: MutableList<UByte>) {
    val out1 = out
    val out2: UByteArray = (out1.subList(0, 2)).toUByteArray()
    out2 = UShort.toBeBytes(v)
}

public fun UShort.encode(bytes: MutableList<UByte>) {
    val b16 = MutableList(2) { 0u.toUByte() }
    putU16(this, b16)
    bytes.addAll(b16)
}

public fun codecReadUShort(r: Reader): Result<UShort, InvalidMessage> =
    run {
        val matchVal = r.take(2)
        when {
            matchVal != null && matchVal.size == 2 -> {
                val b1 = matchVal[0]
                val b2 = matchVal[1]
                Result.Ok<UShort, InvalidMessage>(UShort.fromBeBytes(listOf(b1, b2)))
            }
            else -> Result.Err<UShort, InvalidMessage>(InvalidMessage.MissingData("u16"))
        }
    }

// Make a distinct type for u24, even though it's a u32 underneath
public open class U24(
    public var value: UInt,
) : Codec<U24> {
    public var field0: UInt
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): U24 = U24(value)

    public override fun encode(bytes: MutableList<UByte>) {
        val beBytes = UInt.toBeBytes(this.value)
        bytes.addAll(beBytes[1 until beBytes.size])
    }

    public companion object {
        public fun read(r: Reader): Result<U24, InvalidMessage> =
            run {
                val matchVal = r.take(3)
                when {
                    matchVal != null && matchVal.size == 3 -> {
                        val a = matchVal[0]
                        val b = matchVal[1]
                        val c = matchVal[2]
                        Result.Ok<U24, InvalidMessage>(U24(run { val bytesTmp1 = ubyteArrayOf(0u.toUByte(), a, b, c); ((bytesTmp1[0].toUInt() shl 24) or (bytesTmp1[1].toUInt() shl 16) or (bytesTmp1[2].toUInt() shl 8) or bytesTmp1[3].toUInt()) }))
                    }
                    else -> Result.Err<U24, InvalidMessage>(InvalidMessage.MissingData("u24"))
                }
            }
    }
}

public fun Int.Companion.from(v: U24): Int = v.value.toInt()

public fun UInt.encode(bytes: MutableList<UByte>) {
    bytes.extend(UInt.toBeBytes(this))
}

public fun codecReadUInt(r: Reader): Result<UInt, InvalidMessage> =
    run {
        val matchVal = r.take(4)
        when {
            matchVal != null && matchVal.size == 4 -> {
                val a = matchVal[0]
                val b = matchVal[1]
                val c = matchVal[2]
                val d = matchVal[3]
                Result.Ok<UInt, InvalidMessage>(UInt.fromBeBytes(listOf(a, b, c, d)))
            }
            else -> Result.Err<UInt, InvalidMessage>(InvalidMessage.MissingData("u32"))
        }
    }

public fun putU64(v: ULong, bytes: MutableList<UByte>) {
    val bytes1 = bytes
    val bytes2: UByteArray = (bytes1.subList(0, 8)).toUByteArray()
    bytes2 = ULong.toBeBytes(v)
}

public fun ULong.encode(bytes: MutableList<UByte>) {
    val b64 = MutableList(8) { 0u.toUByte() }
    putU64(this, b64)
    bytes.addAll(b64)
}

public fun codecReadULong(r: Reader): Result<ULong, InvalidMessage> =
    run {
        val matchVal = r.take(8)
        when {
            matchVal != null && matchVal.size == 8 -> {
                val a = matchVal[0]
                val b = matchVal[1]
                val c = matchVal[2]
                val d = matchVal[3]
                val e = matchVal[4]
                val f = matchVal[5]
                val g = matchVal[6]
                val h = matchVal[7]
                Result.Ok<ULong, InvalidMessage>(ULong.fromBeBytes(listOf(a, b, c, d, e, f, g, h)))
            }
            else -> Result.Err<ULong, InvalidMessage>(InvalidMessage.MissingData("u64"))
        }
    }

/**
 * Implement `Codec` for lists of elements that implement `TlsListElement`.
 *
 * `TlsListElement` provides the size of the length prefix for the list.
 */
public fun <T> List<T>.encode(bytes: MutableList<UByte>) where T : Codec<T>, T : TlsListElement {
    val nest = LengthPrefixedBuffer.new(T.SIZE_LEN, bytes)
    for (i in this) {
        i.encode(nest.buf)
    }
}

public fun <T> codecReadVecT(r: Reader): Result<List<T>, InvalidMessage> where T : Codec<T>, T : TlsListElement {
    val ret: List<T> = List.new()
    for (item in when (val tryResult = TlsListIter.new(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<T>, InvalidMessage>(tryResult.errValue()) }) {
        ret.push(when (val tryResult = item) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<T>, InvalidMessage>(tryResult.errValue()) })
    }
    return Result.Ok<List<T>, InvalidMessage>(ret)
}

/**
 * An iterator over a vector of `TlsListElements`.
 *
 * All uses _MUST_ exhaust the iterator, as errors may be delayed
 * until the last element.
 */
public open class TlsListIter<T>(
    public var sub: Reader,
    public var t: Unit,
) : Iterable<Result<T, InvalidMessage>> where T : Codec<T>, T : TlsListElement {
    override fun iterator(): Iterator<Result<T, InvalidMessage>> = object : AbstractIterator<Result<T, InvalidMessage>>() {
        override fun computeNext() {
            when (val v = this@TlsListIter.next()) {
                null -> done()
                else -> setNext(v)
            }
        }
    }

    public open fun next(readTFn: (Reader) -> Result<T, InvalidMessage>): Result<T, InvalidMessage>? =
        when (this.sub.anyLeft()) {
            true -> readTFn(this.sub)
            false -> null
        }

    public companion object {
        public fun <T> new(r: Reader): Result<TlsListIter<T>, InvalidMessage> where T : Codec<T>, T : TlsListElement {
            val len = when (val tryResult = T.SIZE_LEN.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsListIter<T>, InvalidMessage>(tryResult.errValue()) }
            val sub = when (val tryResult = r.sub(len)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<TlsListIter<T>, InvalidMessage>((tryResult.errValue() as InvalidMessage)); else -> error("Unexpected Result variant: $tryResult") }
            return Result.Ok<TlsListIter<T>, InvalidMessage>(TlsListIter(sub = sub, t = Unit))
        }
    }
}

public fun Unit.encode(arg0: MutableList<UByte>) {}

public fun codecRead(r: Reader): Result<Unit, InvalidMessage> = r.expectEmpty("Empty")

/**
 * A trait for types that can be encoded and decoded in a list.
 *
 * This trait is used to implement `Codec` for `List<T>`. Lists in the TLS wire format are
 * prefixed with a length, the size of which depends on the type of the list elements.
 * As such, the `Codec` implementation for `List<T>` requires an implementation of this trait
 * for its element type `T`.
 */
public interface TlsListElement {
    public val SIZE_LEN: ListLength
}

/**
 * The length of the length prefix for a list.
 *
 * The types that appear in lists are limited to three kinds of length prefixes:
 * 1, 2, and 3 bytes. For the latter kind, we require a `TlsListElement` implementer
 * to specify a maximum length and error if the actual length is larger.
 */
public sealed class ListLength {
    /**
     * U8 but non-empty
     */
    public data class NonZeroU8(public var emptyError: InvalidMessage) : ListLength()
    /**
     * U16, perhaps empty
     */
    public data object U16 : ListLength()
    /**
     * U16 but non-empty
     */
    public data class NonZeroU16(public var emptyError: InvalidMessage) : ListLength()
    /**
     * U24 with imposed upper bound
     */
    public data class U24(public var max: Int, public var error: InvalidMessage) : ListLength()

    public open fun read(r: Reader): Result<Int, InvalidMessage> {
        return Result.Ok<Int, InvalidMessage>(when (this) {
            is NonZeroU8 -> {
                val emptyError = (this as NonZeroU8).emptyError
                when (val matchVal = Int.from(when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, InvalidMessage>(tryResult.errValue()) })) {
                    0 -> { return Result.Err<Int, InvalidMessage>(emptyError) }
                    else -> {
                        val len = matchVal
                        len
                    }
                }
            }
            ListLength.U16 -> Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, InvalidMessage>(tryResult.errValue()) })
            is NonZeroU16 -> {
                val emptyError1 = (this as NonZeroU16).emptyError
                when (val matchVal1 = Int.from(when (val tryResult = UShort.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, InvalidMessage>(tryResult.errValue()) })) {
                    0 -> { return Result.Err<Int, InvalidMessage>(emptyError1) }
                    else -> {
                        val len1 = matchVal1
                        len1
                    }
                }
            }
            else -> {
                val max = this.max
                val error = this.error
                run {
                    val matchVal2 = Int.from(when (val tryResult = U24.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, InvalidMessage>(tryResult.errValue()) })
                    when {
                        matchVal2 > max -> {
                            val len2 = matchVal2
                            return Result.Err<Int, InvalidMessage>(error)
                        }
                        else -> {
                            val len3 = matchVal2
                            len3
                        }
                    }
                }
            }
        })
    }
}

/**
 * Tracks encoding a length-delimited structure in a single pass.
 */
public open class LengthPrefixedBuffer(
    public var buf: MutableList<UByte>,
    public var lenOffset: Int,
    public var sizeLen: ListLength,
) : AutoCloseable {
    override fun close() {
        this.drop()
    }

    /**
     * Goes back and corrects the length previously inserted at the start of the structure.
     */
    public open fun drop() {
        when (this.sizeLen) {
            is ListLength.NonZeroU8 -> {
                val len = this.buf.size - this.lenOffset - 1
                check(len <= 0xff)
                this.buf[this.lenOffset] = len.toUByte()
            }
            ListLength.U16, is ListLength.NonZeroU16 -> {
                val len1 = this.buf.size - this.lenOffset - 2
                check(len1 <= 0xffff)
                val out: UByteArray = (this.buf.subList(this.lenOffset, this.lenOffset + 2)).toUByteArray()
                out = UShort.toBeBytes(len1.toUShort())
            }
            is ListLength.U24 -> {
                val len2 = this.buf.size - this.lenOffset - 3
                check(len2 <= 0xffffff)
                val lenBytes = UInt.toBeBytes(len2.toUInt())
                val out1: UByteArray = (this.buf.subList(this.lenOffset, this.lenOffset + 3)).toUByteArray()
                run { val dstTmp2 = out1; val srcTmp2 = lenBytes[1 until lenBytes.size]; for (idxTmp2 in srcTmp2.indices) dstTmp2[idxTmp2] = srcTmp2[idxTmp2] }
            }
        }
    }

    public companion object {
        /**
         * Inserts a dummy length into `buf`, and remembers where it went.
         *
         * After this, the body of the length-delimited structure should be appended to `LengthPrefixedBuffer.buf`.
         * The length header is corrected in `LengthPrefixedBuffer.drop`.
         */
        public fun new(sizeLen: ListLength, buf: MutableList<UByte>): LengthPrefixedBuffer {
            val lenOffset = buf.size
            buf.extend(when (sizeLen) {
                is ListLength.NonZeroU8 -> listOf(0xff)
                ListLength.U16, is ListLength.NonZeroU16 -> listOf(0xff, 0xff)
                is ListLength.U24 -> listOf(0xff, 0xff, 0xff)
            })
            return LengthPrefixedBuffer(buf = buf, lenOffset = lenOffset, sizeLen = sizeLen)
        }
    }
}
