// port-lint: source polyfill.rs
package io.github.kotlinmania.rustls.polyfill

import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.splitAt

// Note(Note): remove once MSRV reaches 1.80
// Complicated conditional compilation guards elided

/**
 * Non-panicking `val (nonce, ciphertext) = ciphertext.splitAt(...)`.
 */
public fun trySplitAt(slice: List<UByte>, mid: Int): Pair<List<UByte>, List<UByte>>? =
    when (mid > slice.size) {
        true -> null
        false -> slice.splitAt(mid)
    }
