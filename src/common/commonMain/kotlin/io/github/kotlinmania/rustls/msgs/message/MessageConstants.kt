package io.github.kotlinmania.rustls.msgs.message

import io.github.kotlinmania.rustls.msgs.message.MessagePayload.*

/**
 * Content type, version and size.
 */
public val HEADER_SIZE: Int = 1 + 2 + 2

/**
 * Maximum message payload size.
 * That's 2^14 payload bytes and a 2KB allowance for ciphertext overheads.
 */
public val MAX_PAYLOAD: UShort = 16384u.toUShort() + 2048u.toUShort()

/**
 * Maximum on-the-wire message size.
 */
public val MAX_WIRE_SIZE: Int = MAX_PAYLOAD.toInt() + HEADER_SIZE
