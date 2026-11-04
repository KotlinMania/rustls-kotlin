// port-lint: source msgs/codec.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.codec

import io.github.kotlinmania.rustls.InvalidMessage

/**
 * Wrapper over a slice of bytes that allows reading chunks from
 * with the current position state held using a cursor.
 *
 * A new reader for a sub section of the buffer can be created
 * using the `sub` function or a section of a certain length can
 * be obtained using the `take` function
 */
public class Reader private constructor(
    /**
     * The underlying buffer storing the readers content
     */
    private val buffer: List<UByte>,
    /**
     * Stores the current reading position for the buffer
     */
    private var cursor: Int,
) {
    /**
     * Attempts to create a new Reader on a sub section of this
     * readers bytes by taking a slice of the provided `length`
     * will return null if there is not enough bytes
     */
    public fun sub(length: Int): Result<Reader> =
        when (val matchVal = this.take(length)) {
            null -> Result.failure(InvalidMessage.MessageTooShort)
            else -> {
                val bytes = matchVal
                Result.success(Reader.init(bytes))
            }
        }

    /**
     * Borrows a slice of all the remaining bytes
     * that appear after the cursor position.
     *
     * Moves the cursor to the end of the buffer length.
     */
    public fun rest(): List<UByte> {
        val rest = this.buffer.subList(this.cursor, this.buffer.size)
        this.cursor = this.buffer.size
        return rest
    }

    /**
     * Attempts to borrow a slice of bytes from the current
     * cursor position of `length` if there is not enough
     * bytes remaining after the cursor to take the length
     * then null is returned instead.
     */
    public fun take(length: Int): List<UByte>? {
        require(length >= 0) { "length must be non-negative" }
        if (this.left() < length) {
            return null
        }
        val current = this.cursor
        this.cursor += length
        return this.buffer.subList(current, current + length)
    }

    /**
     * Used to check whether the reader has any content left
     * after the cursor (cursor has not reached end of buffer)
     */
    public fun anyLeft(): Boolean = this.cursor < this.buffer.size

    public fun expectEmpty(name: String): Result<Unit> =
        when (this.anyLeft()) {
            true -> Result.failure(InvalidMessage.TrailingData(name))
            false -> Result.success(Unit)
        }

    /**
     * Returns the cursor position which is also the number
     * of bytes that have been read from the buffer.
     */
    public fun used(): Int = this.cursor

    /**
     * Returns the number of bytes that are still able to be
     * read (The number of remaining takes)
     */
    public fun left(): Int = this.buffer.size - this.cursor

    public companion object {
        /**
         * Creates a new Reader of the provided `bytes` slice with
         * the initial cursor position of zero.
         */
        public fun init(bytes: ByteArray): Reader = init(bytes.map { it.toUByte() })

        public fun init(bytes: List<UByte>): Reader = Reader(buffer = bytes, cursor = 0)
    }
}

/**
 * Trait for implementing encoding and decoding functionality
 * on something.
 */
public interface Codec {
    /**
     * Function for encoding itself by appending itself to
     * the provided vec of bytes.
     */
    public fun encode(bytes: MutableList<UByte>)

    /**
     * Convenience function for encoding the implementation
     * into a vec and returning it
     */
    public fun getEncoding(): List<UByte> {
        var bytes = mutableListOf<UByte>()
        this.encode(bytes)
        return bytes
    }
}

public interface CodecReader<T> {
    public fun readBytes(bytes: ByteArray): Result<T> = readBytes(bytes.map { it.toUByte() })

    /**
     * Function for decoding itself from the provided reader
     * will return Some if the decoding was successful or
     * null if it was not.
     */
    public fun read(r: Reader): Result<T>

    /**
     * Function for wrapping a call to the read function in
     * a Reader for the slice of bytes provided
     *
     * Returns `InvalidMessage.ExcessData` if
     * `read` does not read the entirety of `bytes`.
     */
    public fun readBytes(bytes: List<UByte>): Result<T> {
        var reader = Reader.init(bytes)
        return read(reader).fold(
            onSuccess = closure@{ r ->
                reader.expectEmpty("read_bytes").getOrElse { return@closure Result.failure(it) }
                Result.success(r)
            },
            onFailure = { Result.failure(it) },
        )
    }
}

public fun UByte.encode(bytes: MutableList<UByte>) {
    bytes.add(this)
}

public fun codecUByte(r: Reader): Result<UByte> =
    runCatching {
        val b = r.take(1) ?: throw InvalidMessage.MissingData("u8")
        b[0]
    }

internal fun putU16(v: UShort, out: MutableList<UByte>) {
    require(out.size >= 2)
    out[0] = (v.toInt() ushr 8).toUByte()
    out[1] = v.toUByte()
}

public fun UShort.encode(bytes: MutableList<UByte>) {
    val v = this.toInt()
    bytes.add(((v ushr 8) and 0xff).toUByte())
    bytes.add((v and 0xff).toUByte())
}

public fun codecUShort(r: Reader): Result<UShort> =
    runCatching {
        val b = r.take(2) ?: throw InvalidMessage.MissingData("u16")
        val v = ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
        v.toUShort()
    }

public class U24(
    public var value: UInt,
) : Codec {
    public fun fmt(f: StringBuilder) {
        f.append("u24(").append(value).append(")")
    }

    public fun clone(): U24 = U24(this.value)

    public override fun encode(bytes: MutableList<UByte>) {
        bytes.addAll(value.toBeBytes().drop(1))
    }

    public companion object {
        public fun read(r: Reader): Result<U24> =
            runCatching {
                val b = r.take(3) ?: throw InvalidMessage.MissingData("u24")
                U24((b[0].toUInt() shl 16) or (b[1].toUInt() shl 8) or b[2].toUInt())
            }
    }
}

public fun fromInt(v: U24): Int = v.value.toInt()

public fun UInt.encode(bytes: MutableList<UByte>) {
    val v = this.toLong()
    bytes.add(((v ushr 24) and 0xff).toUByte())
    bytes.add(((v ushr 16) and 0xff).toUByte())
    bytes.add(((v ushr 8) and 0xff).toUByte())
    bytes.add((v and 0xff).toUByte())
}

public fun codecUInt(r: Reader): Result<UInt> =
    runCatching {
        val b = r.take(4) ?: throw InvalidMessage.MissingData("u32")
        val v =
            ((b[0].toLong() and 0xff) shl 24) or
                ((b[1].toLong() and 0xff) shl 16) or
                ((b[2].toLong() and 0xff) shl 8) or
                (b[3].toLong() and 0xff)
        v.toUInt()
    }

internal fun putU64(v: ULong, bytes: MutableList<UByte>) {
    require(bytes.size >= 8)
    for (i in 0..7) bytes[i] = (v shr ((7 - i) * 8)).toUByte()
}

public fun ULong.encode(bytes: MutableList<UByte>) {
    val v = this.toLong()
    for (i in 7 downTo 0) {
        bytes.add(((v ushr (i * 8)) and 0xff).toUByte())
    }
}

public fun codecULong(r: Reader): Result<ULong> =
    runCatching {
        val b = r.take(8) ?: throw InvalidMessage.MissingData("u64")
        var v = 0L
        for (i in 0..7) {
            v = (v shl 8) or (b[i].toLong() and 0xff)
        }
        v.toULong()
    }

/**
 * Implement `Codec` for lists of elements that implement `TlsListElement`.
 *
 * `TlsListElement` provides the size of the length prefix for the list.
 */
internal fun <T : Codec> List<T>.encode(bytes: MutableList<UByte>, element: TlsListElement<T>) {
    LengthPrefixedBuffer.new(element.sizeLen, bytes).use { nest ->
        for (i in this) i.encode(nest.buf)
    }
}

internal fun <T> codecVecT(r: Reader, element: TlsListElement<T>): Result<List<T>> {
    val iter = TlsListIter.new(r, element).getOrElse { return Result.failure(it) }
    val ret = mutableListOf<T>()
    for (item in iter) ret.add(item.getOrElse { return Result.failure(it) })
    return Result.success(ret)
}

/**
 * An iterator over a vector of `TlsListElements`.
 *
 * All uses _MUST_ exhaust the iterator, as errors may be delayed
 * until the last element.
 */
internal class TlsListIter<T> private constructor(
    private val sub: Reader,
    private val element: TlsListElement<T>,
) : Iterable<Result<T>> {
    override fun iterator(): kotlin.collections.Iterator<Result<T>> =
        object : AbstractIterator<Result<T>>() {
            override fun computeNext() {
                when (val v = this@TlsListIter.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public fun next(): Result<T>? = if (sub.anyLeft()) element.read(sub) else null

    public companion object {
        internal fun <T> new(r: Reader, element: TlsListElement<T>): Result<TlsListIter<T>> {
            val len = element.sizeLen.read(r).getOrElse { return Result.failure(it) }
            val sub = r.sub(len).getOrElse { return Result.failure(it) }
            return Result.success(TlsListIter(sub, element))
        }
    }
}

public fun Unit.encode(bytes: MutableList<UByte>) {}

public fun codec(r: Reader): Result<Unit> = r.expectEmpty("Empty")

/**
 * A trait for types that can be encoded and decoded in a list.
 *
 * This trait is used to implement `Codec` for `List<T>`. Lists in the TLS wire format are
 * prefixed with a length, the size of which depends on the type of the list elements.
 * As such, the `Codec` implementation for `List<T>` requires an implementation of this trait
 * for its element type `T`.
 */
internal interface TlsListElement<T> : CodecReader<T> {
    public val sizeLen: ListLength
}

/**
 * The length of the length prefix for a list.
 *
 * The types that appear in lists are limited to three kinds of length prefixes:
 * 1, 2, and 3 bytes. For the latter kind, we require a `TlsListElement` implementer
 * to specify a maximum length and error if the actual length is larger.
 */
internal sealed class ListLength {
    /**
     * U8 but non-empty
     */
    public data class NonZeroU8(
        public var emptyError: InvalidMessage,
    ) : ListLength()

    /**
     * U16, perhaps empty
     */
    public data object U16 : ListLength()

    /**
     * U16 but non-empty
     */
    public data class NonZeroU16(
        public var emptyError: InvalidMessage,
    ) : ListLength()

    /**
     * U24 with imposed upper bound
     */
    public data class U24(
        public var max: Int,
        public var error: InvalidMessage,
    ) : ListLength()

    internal fun read(r: Reader): Result<Int> =
        runCatching {
            when (this) {
                is NonZeroU8 -> {
                    val len = codecUByte(r).getOrThrow().toInt()
                    if (len == 0) throw emptyError
                    len
                }
                is U16 -> codecUShort(r).getOrThrow().toInt()
                is NonZeroU16 -> {
                    val len = codecUShort(r).getOrThrow().toInt()
                    if (len == 0) throw emptyError
                    len
                }
                is U24 -> {
                    val len =
                        io.github.kotlinmania.rustls.msgs.codec.U24
                            .read(r)
                            .getOrThrow()
                            .value
                            .toInt()
                    if (len > max) throw error
                    len
                }
            }
        }
}

/**
 * Tracks encoding a length-delimited structure in a single pass.
 */
internal class LengthPrefixedBuffer private constructor(
    internal val buf: MutableList<UByte>,
    private val lenOffset: Int,
    private val sizeLen: ListLength,
) : AutoCloseable {
    /**
     * Goes back and corrects the length previously inserted at the start of the structure.
     */
    public override fun close() {
        when (sizeLen) {
            is ListLength.NonZeroU8 -> {
                val len = buf.size - lenOffset - 1
                check(len <= 0xff) { "payload exceeds u8 length: $len" }
                buf[lenOffset] = len.toUByte()
            }
            is ListLength.U16, is ListLength.NonZeroU16 -> {
                val len = buf.size - lenOffset - 2
                check(len <= 0xffff) { "payload exceeds u16 length: $len" }
                buf[lenOffset] = ((len ushr 8) and 0xff).toUByte()
                buf[lenOffset + 1] = (len and 0xff).toUByte()
            }
            is ListLength.U24 -> {
                val len = buf.size - lenOffset - 3
                check(len <= 0xffffff) { "payload exceeds u24 length: $len" }
                buf[lenOffset] = ((len ushr 16) and 0xff).toUByte()
                buf[lenOffset + 1] = ((len ushr 8) and 0xff).toUByte()
                buf[lenOffset + 2] = (len and 0xff).toUByte()
            }
        }
    }

    public companion object {
        /**
         * Inserts a dummy length into `buf`, and remembers where it went.
         *
         * After this, the body of the length-delimited structure should be appended to `LengthPrefixedBuffer.buf`.
         * The length header is corrected in `LengthPrefixedBuffer.close`.
         */
        internal fun new(sizeLen: ListLength, buf: MutableList<UByte>): LengthPrefixedBuffer {
            val lenOffset = buf.size
            val prefix =
                when (sizeLen) {
                    is ListLength.NonZeroU8 -> 1
                    ListLength.U16, is ListLength.NonZeroU16 -> 2
                    is ListLength.U24 -> 3
                }
            repeat(prefix) { buf.add(0xffu) }
            return LengthPrefixedBuffer(buf, lenOffset, sizeLen)
        }
    }
}

public fun UByte.toBeBytes(): UByteArray = ubyteArrayOf(this)
public fun UShort.toBeBytes(): UByteArray = ubyteArrayOf((toInt() ushr 8).toUByte(), toUByte())
public fun UInt.toBeBytes(): UByteArray = ubyteArrayOf((this shr 24).toUByte(), (this shr 16).toUByte(), (this shr 8).toUByte(), toUByte())
public fun ULong.toBeBytes(): UByteArray = UByteArray(8) { (this shr ((7 - it) * 8)).toUByte() }
