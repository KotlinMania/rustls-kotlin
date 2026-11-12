// port-lint: source check.rs
package io.github.kotlinmania.rustls.check

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.warn
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload

/**
 * For a message and a handshake payload variant, return the selected payload if the variant matches.
 * Otherwise quote [handshakeType] as the expected handshake type in the error.
 * The selector matches the variant; [handshakeType] supplies diagnostics only.
 */
internal inline fun <T : Any> requireHandshakeMsg(
    message: Message,
    handshakeType: HandshakeType,
    select: (HandshakePayload) -> T?,
): Result<T> {
    val payload = message.payload
    if (payload is MessagePayload.Handshake) {
        val value = select(payload.parsed.value)
        if (value != null) return Result.success(value)
    }
    return Result.failure(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(handshakeType)))
}

/** Like [requireHandshakeMsg], but moves the payload out on both success and failure. */
internal inline fun <T : Any> requireHandshakeMsgMove(
    message: Message,
    handshakeType: HandshakeType,
    select: (HandshakePayload) -> T?,
): Result<T> {
    val payload = message.takePayload()
    if (payload is MessagePayload.Handshake) {
        val value = select(payload.parsed.value)
        if (value != null) return Result.success(value)
    }
    return Result.failure(inappropriateHandshakeMessage(payload, listOf(ContentType.Handshake), listOf(handshakeType)))
}

internal fun inappropriateMessage(payload: MessagePayload, contentTypes: List<ContentType>): Error {
    warn("rustls::check", Arguments("Received a ${payload.contentType()} message while expecting $contentTypes", emptyList()))
    return Error.InappropriateMessage(expectTypes = contentTypes.toList(), gotType = payload.contentType())
}

internal fun inappropriateHandshakeMessage(payload: MessagePayload, contentTypes: List<ContentType>, handshakeTypes: List<HandshakeType>): Error =
    when (payload) {
        is MessagePayload.Handshake -> {
            val parsed = payload.parsed
            val gotType = parsed.value.handshakeType()
            warn("rustls::check", Arguments("Received a $gotType handshake message while expecting $handshakeTypes", emptyList()))
            Error.InappropriateHandshakeMessage(expectTypes = handshakeTypes.toList(), gotType = gotType)
        }
        else -> {
            val payload1 = payload
            inappropriateMessage(payload1, contentTypes)
        }
    }
