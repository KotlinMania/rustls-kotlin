package io.github.kotlinmania.rustls.msgs.codec

/** A half-open byte interval. */
public data class ByteRange(
    public val start: Int,
    public val end: Int,
) {
    init {
        require(start >= 0 && end >= start)
    }
    public val size: Int get() = end - start
}

/** A bounded read-only view into shared byte storage. */
public open class ByteSlice internal constructor(
    internal val storage: ByteArray,
    internal val offset: Int,
    public final override val size: Int,
) : AbstractList<UByte>() {
    init {
        require(offset >= 0 && size >= 0 && offset <= storage.size - size)
    }
    public final override fun get(index: Int): UByte {
        if (index !in 0 until size) throw IndexOutOfBoundsException("byte index $index outside $size")
        return storage[offset + index].toUByte()
    }
    public open fun slice(start: Int, end: Int): ByteSlice {
        require(start >= 0 && end >= start && end <= size)
        return ByteSlice(storage, offset + start, end - start)
    }
    public fun slice(range: ByteRange): ByteSlice = slice(range.start, range.end)
    public fun toByteArray(): ByteArray = storage.copyOfRange(offset, offset + size)
    public companion object {
        public fun from(bytes: ByteArray): ByteSlice = ByteSlice(bytes, 0, bytes.size)
    }
}

/** A bounded writable view; slicing retains the same backing storage. */
public class MutableByteSlice internal constructor(
    storage: ByteArray,
    offset: Int,
    size: Int,
) : ByteSlice(storage, offset, size) {
    public operator fun set(index: Int, value: UByte) {
        if (index !in 0 until size) throw IndexOutOfBoundsException("byte index $index outside $size")
        storage[offset + index] = value.toByte()
    }
    public override fun slice(start: Int, end: Int): MutableByteSlice {
        require(start >= 0 && end >= start && end <= size)
        return MutableByteSlice(storage, offset + start, end - start)
    }
    public fun copyWithin(from: ByteRange, to: Int) {
        require(from.end <= size && to >= 0 && to <= size - from.size)
        storage.copyInto(storage, offset + to, offset + from.start, offset + from.end)
    }
    public companion object {
        public fun from(bytes: ByteArray): MutableByteSlice = MutableByteSlice(bytes, 0, bytes.size)
    }
}

/** A reader fills a writable destination and returns its actual byte count. */
internal fun interface BufferReader {
    fun read(destination: MutableByteSlice): Result<Int>
}

internal class InvalidBufferedData(
    message: String,
) : Exception(message)
