// port-lint: source lock.rs
package io.github.kotlinmania.rustls.lock.nostdlock

import io.github.kotlinmania.rustlang.core.result.Result

/**
 * A no-std compatible wrapper around [Lock].
 */
public open class Mutex<T>(
    public var inner: Lock<T>,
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
        public fun <T, M> new(value: T, makeMutexMFn: (T) -> Lock<T>): Mutex<T> where M : MakeMutex = Mutex(inner = makeMutexMFn(value))
    }
}

/**
 * A lock protecting shared data.
 */
public interface Lock<T> {
    /**
     * Acquire the lock.
     */
    public fun lock(): Result<MutexGuard<T>, Poisoned>
}

/**
 * A lock builder.
 */
public interface MakeMutex {
    /**
     * Create a new mutex.
     */
    public fun <T> makeMutex(value: T): Lock<T>
}

/**
 * A no-std compatible mutex guard.
 */
public typealias MutexGuard<T> = Any

/**
 * A marker type used to indicate `Lock.lock` failed due to a poisoned lock.
 */
public open class Poisoned {
    public companion object
}
