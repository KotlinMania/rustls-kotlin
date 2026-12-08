// port-lint: source ticketer.rs
package io.github.kotlinmania.rustls.ticketer

import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets

public open class TicketSwitcherState(
    public var next: ProducesTickets?,
    public var current: ProducesTickets,
    public var previous: ProducesTickets?,
    public var nextSwitchTime: ULong,
) {
    public companion object
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).

public open class TicketRotatorState(
    public var current: ProducesTickets,
    public var previous: ProducesTickets?,
    public var nextSwitchTime: ULong,
) {
    public companion object
}

// Omitted quickcheck/rand property test items pending quickcheck-kotlin / rand-kotlin port (Hermes Kanban card 19971811).
