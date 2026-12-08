// port-lint: source versions.rs
package io.github.kotlinmania.rustls.versions

import io.github.kotlinmania.rustlang.core.fmt.DebugList
import io.github.kotlinmania.rustls.enums.ProtocolVersion

/**
 * A TLS protocol version supported by rustls.
 *
 * All possible instances of this class are provided by the library in
 * the [AllVersions] array, as well as individually as [Tls12]
 * and [Tls13].
 */
public open class SupportedProtocolVersion(
    /**
     * The TLS enumeration naming this version.
     */
    public var version: ProtocolVersion,
) {
    public open fun fmt(f: StringBuilder) {
        this.version.fmt(f)
    }

    public companion object
}

/**
 * TLS1.2
 */
public var TLS12: SupportedProtocolVersion = SupportedProtocolVersion(version = ProtocolVersion.Tlsv12)

/**
 * TLS1.3
 */
public var TLS13: SupportedProtocolVersion = SupportedProtocolVersion(version = ProtocolVersion.Tlsv13)

/**
 * A list of all the protocol versions supported by rustls.
 */
public var ALL_VERSIONS: List<SupportedProtocolVersion> = listOf(TLS13, TLS12)

/**
 * The version configuration that an application should use by default.
 *
 * This will be [AllVersions] for now, but gives space in the future
 * to remove a version from here and require users to opt-in to older
 * versions.
 */
public var DEFAULT_VERSIONS: List<SupportedProtocolVersion> = ALL_VERSIONS

public open class EnabledVersions(
    public var tls12: SupportedProtocolVersion?,
    public var tls13: SupportedProtocolVersion?,
) {
    public open fun clone(): EnabledVersions = EnabledVersions(tls12, tls13)

    public open fun fmt(f: StringBuilder) {
        var list = DebugList(f)
        when (val matchVal = this.tls12) {
            null -> {}
            else -> {
                val v = matchVal
                list = list.entry(v)
            }
        }
        when (val matchVal1 = this.tls13) {
            null -> {}
            else -> {
                val v1 = matchVal1
                list = list.entry(v1)
            }
        }
        list.finish()
    }

    public open fun contains(version: ProtocolVersion): Boolean =
        when (version) {
            ProtocolVersion.Tlsv12 -> this.tls12 != null
            ProtocolVersion.Tlsv13 -> this.tls13 != null
            else -> false
        }

    public companion object {
        public fun new(versions: List<SupportedProtocolVersion>): EnabledVersions {
            val ev = EnabledVersions(tls12 = null, tls13 = null)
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
