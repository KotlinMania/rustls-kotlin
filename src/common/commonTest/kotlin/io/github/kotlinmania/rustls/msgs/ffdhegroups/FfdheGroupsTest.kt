// port-lint: tests src/msgs/ffdhe_groups.rs
package io.github.kotlinmania.rustls.msgs.ffdhegroups

import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import kotlin.test.Test

class FfdheGroupsTest {
    @Test
    public fun namedGroupFfdheGroupRoundtrip() {
        val ffdheGroups = listOf(NamedGroup.Ffdhe2048, NamedGroup.Ffdhe3072, NamedGroup.Ffdhe4096, NamedGroup.Ffdhe6144, NamedGroup.Ffdhe8192)
        for (g in ffdheGroups) {
            val roundtrip = FfdheGroup.fromNamedGroup(g)!!.namedGroup()
            check(roundtrip == g)
        }
    }
}
