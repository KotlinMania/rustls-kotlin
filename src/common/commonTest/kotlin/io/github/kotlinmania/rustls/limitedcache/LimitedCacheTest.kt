// port-lint: tests src/limited_cache.rs
package io.github.kotlinmania.rustls.limitedcache

import kotlin.test.Test

class LimitedCacheTest {
    @Test
    public fun testUpdatesExistingItem() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.insert("abc", 1)
        t.insert("abc", 2)
        check(t.get("abc")?.value == 2)
    }

    @Test
    public fun testEvictsOldestItem() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.insert("abc", 1)
        t.insert("def", 2)
        t.insert("ghi", 3)
        check(t.get("abc")?.value == null)
        check(t.get("def")?.value == 2)
        check(t.get("ghi")?.value == 3)
    }

    @Test
    public fun testEvictsSecondOldestItemIfFirstRemoved() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.insert("abc", 1)
        t.insert("def", 2)
        check(t.remove("abc")?.value == 1)
        t.insert("ghi", 3)
        t.insert("jkl", 4)
        check(t.get("abc")?.value == null)
        check(t.get("def")?.value == null)
        check(t.get("ghi")?.value == 3)
        check(t.get("jkl")?.value == 4)
    }

    @Test
    public fun testEvictsAfterSecondOldestItemRemoved() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.insert("abc", 1)
        t.insert("def", 2)
        check(t.remove("def")?.value == 2)
        check(t.get("abc")?.value == 1)
        t.insert("ghi", 3)
        t.insert("jkl", 4)
        check(t.get("abc")?.value == null)
        check(t.get("def")?.value == null)
        check(t.get("ghi")?.value == 3)
        check(t.get("jkl")?.value == 4)
    }

    @Test
    public fun testRemovesAllItems() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.insert("abc", 1)
        t.insert("def", 2)
        check(t.remove("def")?.value == 2)
        check(t.remove("abc")?.value == 1)
        t.insert("ghi", 3)
        t.insert("jkl", 4)
        t.insert("mno", 5)
        check(t.get("abc")?.value == null)
        check(t.get("def")?.value == null)
        check(t.get("ghi")?.value == null)
        check(t.get("jkl")?.value == 4)
        check(t.get("mno")?.value == 5)
    }

    @Test
    public fun testInsertsManyItems() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        repeat(10000) {
            t.insert("abc", 1)
            t.insert("def", 2)
            t.insert("ghi", 3)
        }
    }

    @Test
    public fun testGetOrInsertDefaultAndEditEvictsOldItemsToMeetCapacity() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.getOrInsertDefaultAndEdit("abc", { v -> v.value += 1 })
        t.getOrInsertDefaultAndEdit("def", { v -> v.value += 2 })
        // evicts "abc"
        t.getOrInsertDefaultAndEdit("ghi", { v -> v.value += 3 })
        check(t.get("abc")?.value == null)
        // evicts "def"
        t.getOrInsertDefaultAndEdit("jkl", { v -> v.value += 4 })
        check(t.get("def")?.value == null)
        // evicts "ghi"
        t.getOrInsertDefaultAndEdit("abc", { v -> v.value += 5 })
        check(t.get("ghi")?.value == null)
        // evicts "jkl"
        t.getOrInsertDefaultAndEdit("def", { v -> v.value += 6 })
        check(t.get("abc")?.value == 5)
        check(t.get("def")?.value == 6)
        check(t.get("ghi")?.value == null)
        check(t.get("jkl")?.value == null)
    }

    @Test
    public fun testGetOrInsertDefaultAndEditEditsExistingItem() {
        val t = LimitedCache.new<String, Int>(3, { 0 }, { it })
        t.getOrInsertDefaultAndEdit("abc", { v -> v.value += 1 })
        t.getOrInsertDefaultAndEdit("abc", { v -> v.value += 2 })
        t.getOrInsertDefaultAndEdit("abc", { v -> v.value += 3 })
        check(t.get("abc")?.value == 6)
    }

    @Test
    fun nullableValuesAndKeysRemainDistinguishableFromAbsentEntries() {
        val cache = LimitedCache.new<String?, String?>(3, { null }, { it })
        cache.insert(null, null)
        val present = kotlin.test.assertNotNull(cache.get(null))
        kotlin.test.assertNull(present.value)
        kotlin.test.assertNull(cache.get("missing"))
        kotlin.test.assertNotNull(cache.getMut(null)).value = "changed"
        kotlin.test.assertEquals("changed", cache.get(null)?.value)
        cache.insert("second", null)
        cache.insert("third", "value")
        kotlin.test.assertNull(cache.get(null))
        kotlin.test.assertNotNull(cache.remove("second"))
    }

    @Test
    fun editingDoesNotRefreshInsertionOrder() {
        val cache = LimitedCache.new<String, Int>(3, { 0 }, { it })
        cache.insert("first", 1)
        cache.insert("second", 2)
        cache.getOrInsertDefaultAndEdit("first") { it.value += 10 }
        cache.insert("third", 3)
        kotlin.test.assertNull(cache.get("first"))
        kotlin.test.assertEquals(2, cache.get("second")?.value)
        kotlin.test.assertEquals(3, cache.get("third")?.value)
    }
}
