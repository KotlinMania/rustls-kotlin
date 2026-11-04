// port-lint: source bs_debug.rs
package io.github.kotlinmania.rustls.bsdebug

/**
 * Alternative implementation of `toString` for byte slice.
 *
 * Standard `Debug` implementation for `[UByte]` is comma separated
 * list of numbers. Since large amount of byte strings are in fact
 * ASCII strings or contain a lot of ASCII strings (e. g. HTTP),
 * it is convenient to print strings as ASCII when possible.
 *
 * This struct wraps `[UByte]` just to override `toString`.
 *
 * `BsDebug` is not a part of public API of bytes crate.
 */
internal class BsDebug(
    internal val value: List<UByte>,
) {
    public fun fmt(fmt: StringBuilder) {
        fmt.append("b\"")
        for (byte in this.value) {
            val c = byte.toInt()
            // https://doc.rust-lang.org/reference.html#byte-escapes
            if (c == 10) {
                fmt.append("\\n")
            } else if (c == 13) {
                fmt.append("\\r")
            } else if (c == 9) {
                fmt.append("\\t")
            } else if (c == 92 || c == 34) {
                fmt.append("\\${c.toChar()}")
            } else if (c == 0) {
                fmt.append("\\0")
                // ASCII printable
            } else if ((0x20 until 0x7f).contains(c)) {
                fmt.append("${c.toChar()}")
            } else {
                fmt.append("\\x").append(HEX[c ushr 4]).append(HEX[c and 15])
            }
        }
        fmt.append("\"")
    }
    public override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    private companion object {
        const val HEX: String = "0123456789abcdef"
    }
}
