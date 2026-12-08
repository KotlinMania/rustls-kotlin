@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.KxDecode
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite

public fun joinRandoms(first: UByteArray, second: UByteArray): UByteArray {
    val randoms = UByteArray(64) { 0u.toUByte() }
    first.copyInto(randoms, destinationOffset = 0)
    second.copyInto(randoms, destinationOffset = 32)
    return randoms
}

public fun <T : KxDecode<T>> decodeKxParams(kxAlgorithm: KeyExchangeAlgorithm, common: CommonState, kxParams: List<UByte>, decodeTFn: (Reader, KeyExchangeAlgorithm) -> Result<T, InvalidMessage>): Result<T, Error> {
    val rd = Reader.init(kxParams)
    val kxParams1 = when (val tryResult = decodeTFn(rd, kxAlgorithm)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<T, Error>(tryResult.errValue()) }
    return when (rd.anyLeft()) {
        false -> Result.Ok<T, Error>(kxParams1)
        true -> Result.Err<T, Error>(common.sendFatalAlert(AlertDescription.DecodeError, InvalidMessage.InvalidDhParams))
    }
}

public fun fromSupportedCipherSuite(s: Tls12CipherSuite): SupportedCipherSuite = SupportedCipherSuite.Tls12(s)
