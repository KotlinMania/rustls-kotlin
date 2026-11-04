// port-lint: source time_provider.rs
package io.github.kotlinmania.rustls.timeprovider

import io.github.kotlinmania.rustlspkitypes.UnixTime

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
     * Return `null` if unable to retrieve the time.
     */
    public fun currentTime(): UnixTime?
}

/**
 * Default `TimeProvider` implementation that uses the system clock
 */
public class DefaultTimeProvider : TimeProvider {
    public override fun toString(): String = "DefaultTimeProvider"

    public override fun currentTime(): UnixTime? {
        return UnixTime.now()
    }
}
