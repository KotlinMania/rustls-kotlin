// port-lint: source time_provider.rs
package io.github.kotlinmania.rustls.timeprovider

// The library's source of time.

/**
 * An object that provides the current time.
 *
 * This is used to, for example, check if a certificate has expired during
 * certificate validation, or to check the age of a ticket.
 */
public interface TimeProvider {
    /**
     * Returns the current wall time.
     *
     * This is not required to be monotonic.
     *
     * Return `None` if unable to retrieve the time.
     */
    public fun currentTime(): UnixTime?
}

/**
 * Default `TimeProvider` implementation that uses `std`
 */
public open class DefaultTimeProvider : TimeProvider {
    public override fun currentTime(): UnixTime? = UnixTime.now()

    public companion object
}
