package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * The result from [SupportedKxGroup.startAndComplete].
 */
public class CompletedKeyExchange(
    /**
     * Which group was used.
     */
    public var group: NamedGroup,
    /**
     * Our key share (sometimes a public key).
     */
    public var pubKey: List<UByte>,
    /**
     * The computed shared secret.
     */
    public var secret: SharedSecret,
)
