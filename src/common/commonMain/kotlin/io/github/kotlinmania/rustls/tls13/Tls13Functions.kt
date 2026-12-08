package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite

/**
 * Constructs the signature message specified in section 4.4.3 of RFC8446.
 */
public fun constructClientVerifyMessage(handshakeHash: Output): VerifyMessage = VerifyMessage.new(handshakeHash, CLIENT_CONSTANT)

/**
 * Constructs the signature message specified in section 4.4.3 of RFC8446.
 */
public fun constructServerVerifyMessage(handshakeHash: Output): VerifyMessage = VerifyMessage.new(handshakeHash, SERVER_CONSTANT)

public fun fromSupportedCipherSuite(s: Tls13CipherSuite): SupportedCipherSuite = SupportedCipherSuite.Tls13(s)
