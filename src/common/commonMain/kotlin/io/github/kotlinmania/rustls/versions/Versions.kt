// port-lint: source versions.rs
package io.github.kotlinmania.rustls.versions

import io.github.kotlinmania.rustls.enums.ProtocolVersion

/**
 * A TLS protocol version supported by rustls.
 *
 * All possible instances of this class are provided by the library in
 * the [ALL_VERSIONS] array, as well as individually as [TLS12]
 * and [TLS13].
 */
public class SupportedProtocolVersion internal constructor(
    /**
     * The TLS enumeration naming this version.
     */
    public val version: ProtocolVersion,
) {
    public fun eq(other: SupportedProtocolVersion): Boolean = this.version == other.version

    public override fun equals(other: Any?): Boolean = other is SupportedProtocolVersion && eq(other)
    public override fun hashCode(): Int = version.hashCode()

    public fun fmt(f: StringBuilder) {
        this.version.fmt(f)
    }

    override fun toString(): String = version.toString()
}

/**
 * TLS1.2
 */
public val TLS12: SupportedProtocolVersion = SupportedProtocolVersion(version = ProtocolVersion.Tlsv12)

/**
 * TLS1.3
 */
public val TLS13: SupportedProtocolVersion = SupportedProtocolVersion(version = ProtocolVersion.Tlsv13)

/**
 * A list of all the protocol versions supported by rustls.
 */
public val ALL_VERSIONS: List<SupportedProtocolVersion> = listOf(TLS13, TLS12)

/**
 * The version configuration that an application should use by default.
 *
 * This will be [ALL_VERSIONS] for now, but gives space in the future
 * to remove a version from here and require users to opt-in to older
 * versions.
 */
public val DEFAULT_VERSIONS: List<SupportedProtocolVersion> = ALL_VERSIONS

internal class EnabledVersions private constructor(
    private var tls12: SupportedProtocolVersion? = null,
    private var tls13: SupportedProtocolVersion? = null,
) {
    public fun clone(): EnabledVersions = EnabledVersions(this.tls12, this.tls13)

    public fun fmt(f: StringBuilder) {
        f.append(listOfNotNull(tls12, tls13).joinToString(", ", "[", "]"))
    }

    internal fun contains(version: ProtocolVersion): Boolean =
        when (version) {
            ProtocolVersion.Tlsv12 -> this.tls12 != null
            ProtocolVersion.Tlsv13 -> this.tls13 != null
            else -> false
        }

    public companion object {
        internal fun new(versions: List<SupportedProtocolVersion>): EnabledVersions {
            var ev = EnabledVersions(tls12 = null, tls13 = null)
            for (v in versions) {
                when (v.version) {
                    ProtocolVersion.Tlsv12 -> ev.tls12 = v
                    ProtocolVersion.Tlsv13 -> ev.tls13 = v
                    else -> {}
                }
            }
            return ev
        }
    }
}
