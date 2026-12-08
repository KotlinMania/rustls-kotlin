// port-lint: tests stream.rs
package io.github.kotlinmania.rustls.stream

import io.github.kotlinmania.rustls.client.clientconn.ClientConnection

public typealias Test = Stream<ClientConnection, TcpStream>

public class StreamInlineTests {
    @kotlin.test.Test
    public fun streamCanBeCreatedForConnectionAndTcpstream() {}

    @kotlin.test.Test
    public fun streamownedCanBeCreatedForClientAndTcpstream() {}

    @kotlin.test.Test
    public fun streamownedCanBeCreatedForServerAndTcpstream() {}
}
