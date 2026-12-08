// port-lint: source lock.rs
package io.github.kotlinmania.rustls.lock.stdlock

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.std.sync.nonpoison.mutex.MutexGuard
import io.github.kotlinmania.rustlang.std.sync.nonpoison.mutex.Mutex as StdMutex

/**
 * A wrapper around [std.sync.Mutex].
 */
public open class Mutex<T>(
    public var inner: StdMutex<T>,
) {
    /**
     * Acquires the mutex, blocking the current thread until it is able to do so.
     *
     * This will return `None` in the case the mutex is poisoned.
     */
    public open fun lock(): MutexGuard<T>? = this.inner.lock().ok()

    public companion object {
        /**
         * Creates a new mutex in an unlocked state ready for use.
         */
        public fun <T> new(data: T): Mutex<T> = Mutex(inner = StdMutex.new(data))
    }
}
