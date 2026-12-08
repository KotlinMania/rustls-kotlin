@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13

import io.github.kotlinmania.rustls.crypto.hash.Output

public val SERVER_CONSTANT: UByteArray = "TLS 1.3, server CertificateVerify\u0000".encodeToByteArray().toUByteArray()

public val CLIENT_CONSTANT: UByteArray = "TLS 1.3, client CertificateVerify\u0000".encodeToByteArray().toUByteArray()

public val MAX_VERIFY_MSG: Int = 64 + CLIENT_CONSTANT.size + Output.MAX_LEN
