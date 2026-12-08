// port-lint: source bs_debug.rs
package io.github.kotlinmania.rustls.bsdebug

import io.github.kotlinmania.rustlang.core.result.Result

/**
 * Alternative implementation of `fmt.Debug` for byte slice.
 *
 * Standard `Debug` implementation for `[UByte]` is comma separated
 * list of numbers. Since large amount of byte strings are in fact
 * ASCII strings or contain a lot of ASCII strings (e. g. HTTP),
 * it is convenient to print strings as ASCII when possible.
 *
 * This struct wraps `[UByte]` just to override `fmt.Debug`.
 *
 * `BsDebug` is not a part of public API of bytes crate.
 */
public open class BsDebug(
    public var value: List<UByte>,
) {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(fmt: StringBuilder): Result<Unit, Unit> {
        fmt.append("b\"")
        for (c in this.value) {
            // https://doc.rust-lang.org/reference.html#byte-escapes
            if (c == 10u.toUByte()) {
                fmt.append("\\n")
            } else if (c == 13u.toUByte()) {
                fmt.append("\\r")
            } else if (c == 9u.toUByte()) {
                fmt.append("\\t")
            } else if (c == 92u.toUByte() || c == 34u.toUByte()) {
                fmt.append("\\${c.toInt().toChar()}")
            } else if (c == 0u.toUByte()) {
                fmt.append("\\0")
                // ASCII printable
            } else if ((0x20 until 0x7f).contains(c)) {
                fmt.append("${c.toInt().toChar()}")
            } else {
                fmt.append("\\x$c")
            }
        }
        fmt.append("\"")
        return Result.Ok<Unit, Unit>(Unit)
    }

    public companion object
}
