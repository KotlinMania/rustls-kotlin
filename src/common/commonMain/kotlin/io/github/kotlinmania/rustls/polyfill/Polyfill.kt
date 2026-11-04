// port-lint: source polyfill.rs
package io.github.kotlinmania.rustls.polyfill

// Upstream compatibility helper: remove once the minimum Rust version reaches 1.80.
// Complicated conditional compilation guards elided
/**
 * Non-panicking `val (nonce, ciphertext) = ciphertext.splitAt(...)`.
 */
internal fun trySplitAt(slice: List<UByte>, mid: Int): Pair<List<UByte>, List<UByte>>? =
    when (mid < 0 || mid > slice.size) {
        true -> null
        false -> Pair(slice.subList(0, mid), slice.subList(mid, slice.size))
    }
