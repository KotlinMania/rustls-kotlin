package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.KxDecode

internal fun <T> decodeKxParams(kxAlgorithm: KeyExchangeAlgorithm, common: CommonState, kxParams: List<UByte>, decoder: KxDecode<T>): Result<T> {
    val reader = Reader.init(kxParams)
    val value = decoder.decode(reader, kxAlgorithm).getOrElse { return Result.failure(if (it is InvalidMessage) Error.InvalidMessage(it) else it) }
    return if (!reader.anyLeft()) Result.success(value) else Result.failure(common.sendFatalAlert(AlertDescription.DecodeError, InvalidMessage.InvalidDhParams))
}
