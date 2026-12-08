// port-lint: tests limited_cache.rs
package io.github.kotlinmania.rustls.limitedcache

public typealias Test = LimitedCache<String, Int>

public class LimitedCacheInlineTests {
    @kotlin.test.Test
    public fun testUpdatesExistingItem() {
        val t = LimitedCache.new(3)
        t.insert("abc".into(), 1)
        t.insert("abc".into(), 2)
        check(t.get("abc") == 2)
    }

    @kotlin.test.Test
    public fun testEvictsOldestItem() {
        val t = LimitedCache.new(3)
        t.insert("abc".into(), 1)
        t.insert("def".into(), 2)
        t.insert("ghi".into(), 3)
        check(t.get("abc") == null)
        check(t.get("def") == 2)
        check(t.get("ghi") == 3)
    }

    @kotlin.test.Test
    public fun testEvictsSecondOldestItemIfFirstRemoved() {
        val t = LimitedCache.new(3)
        t.insert("abc".into(), 1)
        t.insert("def".into(), 2)
        check(t.remove("abc") == 1)
        t.insert("ghi".into(), 3)
        t.insert("jkl".into(), 4)
        check(t.get("abc") == null)
        check(t.get("def") == null)
        check(t.get("ghi") == 3)
        check(t.get("jkl") == 4)
    }

    @kotlin.test.Test
    public fun testEvictsAfterSecondOldestItemRemoved() {
        val t = LimitedCache.new(3)
        t.insert("abc".into(), 1)
        t.insert("def".into(), 2)
        check(t.remove("def") == 2)
        check(t.get("abc") == 1)
        t.insert("ghi".into(), 3)
        t.insert("jkl".into(), 4)
        check(t.get("abc") == null)
        check(t.get("def") == null)
        check(t.get("ghi") == 3)
        check(t.get("jkl") == 4)
    }

    @kotlin.test.Test
    public fun testRemovesAllItems() {
        val t = LimitedCache.new(3)
        t.insert("abc".into(), 1)
        t.insert("def".into(), 2)
        check(t.remove("def") == 2)
        check(t.remove("abc") == 1)
        t.insert("ghi".into(), 3)
        t.insert("jkl".into(), 4)
        t.insert("mno".into(), 5)
        check(t.get("abc") == null)
        check(t.get("def") == null)
        check(t.get("ghi") == null)
        check(t.get("jkl") == 4)
        check(t.get("mno") == 5)
    }

    @kotlin.test.Test
    public fun testInsertsManyItems() {
        val t = LimitedCache.new(3)
        for (unused in 0 until 10000) {
            t.insert("abc".into(), 1)
            t.insert("def".into(), 2)
            t.insert("ghi".into(), 3)
        }
    }

    @kotlin.test.Test
    public fun testGetOrInsertDefaultAndEditEvictsOldItemsToMeetCapacity() {
        val t = LimitedCache.new(3)
        t.getOrInsertDefaultAndEdit("abc".into(), { v -> v += 1 })
        t.getOrInsertDefaultAndEdit("def".into(), { v -> v += 2 })
        // evicts "abc"
        t.getOrInsertDefaultAndEdit("ghi".into(), { v -> v += 3 })
        check(t.get("abc") == null)
        // evicts "def"
        t.getOrInsertDefaultAndEdit("jkl".into(), { v -> v += 4 })
        check(t.get("def") == null)
        // evicts "ghi"
        t.getOrInsertDefaultAndEdit("abc".into(), { v -> v += 5 })
        check(t.get("ghi") == null)
        // evicts "jkl"
        t.getOrInsertDefaultAndEdit("def".into(), { v -> v += 6 })
        check(t.get("abc") == 5)
        check(t.get("def") == 6)
        check(t.get("ghi") == null)
        check(t.get("jkl") == null)
    }

    @kotlin.test.Test
    public fun testGetOrInsertDefaultAndEditEditsExistingItem() {
        val t = LimitedCache.new(3)
        t.getOrInsertDefaultAndEdit("abc".into(), { v -> v += 1 })
        t.getOrInsertDefaultAndEdit("abc".into(), { v -> v += 2 })
        t.getOrInsertDefaultAndEdit("abc".into(), { v -> v += 3 })
        check(t.get("abc") == 6)
    }
}
