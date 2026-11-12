package io.github.kotlinmania.rustls.msgs.message

public sealed class MessageError : Exception() {
    public data object TooShortForHeader : MessageError()
    public data object TooShortForLength : MessageError()
    public data object InvalidEmptyPayload : MessageError()
    public data object MessageTooLarge : MessageError()
    public data object InvalidContentType : MessageError()
    public data object UnknownProtocolVersion : MessageError()
}
