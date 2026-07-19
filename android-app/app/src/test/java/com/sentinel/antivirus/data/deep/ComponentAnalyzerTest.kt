package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Covers binary-XML manifest parsing and the component facts drawn from it.
 *
 * Builds real AXML byte streams rather than mocking the parser, so the chunk
 * layout, string pool and typed attribute values are all genuinely exercised —
 * the parts that actually break on a real APK.
 */
class ComponentAnalyzerTest {

    // ---- a minimal AXML writer, so tests exercise the real format ----------

    private class AxmlBuilder {
        private val strings = LinkedHashMap<String, Int>()
        private val chunks = ByteArrayOutputStream()

        fun intern(s: String): Int = strings.getOrPut(s) { strings.size }

        /** A start-element chunk with string-typed attributes. */
        fun start(name: String, attrs: Map<String, String> = emptyMap()) {
            val nameIdx = intern(name)
            val entries = attrs.map { (k, v) -> intern(k) to intern(v) }
            val size = 36 + entries.size * 20
            val b = ByteArrayOutputStream()
            u2(b, 0x0102); u2(b, 0x0010); u4(b, size)
            u4(b, 0); u4(b, -1)          // line, comment
            u4(b, -1); u4(b, nameIdx)    // ns, name
            u2(b, 20); u2(b, 20); u2(b, entries.size)
            u2(b, 0); u2(b, 0); u2(b, 0) // id, class, style
            entries.forEach { (k, v) ->
                u4(b, -1)                // ns
                u4(b, k)                 // name
                u4(b, v)                 // rawValue -> the string itself
                u2(b, 8); b.write(0); b.write(0x03) // size, res0, TYPE_STRING
                u4(b, v)                 // data
            }
            chunks.write(b.toByteArray())
        }

        fun end(name: String) {
            val b = ByteArrayOutputStream()
            u2(b, 0x0103); u2(b, 0x0010); u4(b, 24)
            u4(b, 0); u4(b, -1); u4(b, -1); u4(b, intern(name))
            chunks.write(b.toByteArray())
        }

        fun build(): ByteArray {
            val pool = stringPool()
            val body = chunks.toByteArray()
            val total = 8 + pool.size + body.size
            val out = ByteArrayOutputStream()
            u2(out, 0x0003); u2(out, 0x0008); u4(out, total)
            out.write(pool); out.write(body)
            return out.toByteArray()
        }

        /** UTF-16 pool: the encoding aapt emits by default. */
        private fun stringPool(): ByteArray {
            val data = ByteArrayOutputStream()
            val offsets = mutableListOf<Int>()
            strings.keys.forEach { s ->
                offsets.add(data.size())
                u2(data, s.length)
                s.forEach { c -> u2(data, c.code) }
                u2(data, 0)
            }
            var payload = data.toByteArray()
            if (payload.size % 4 != 0) payload += ByteArray(4 - payload.size % 4)

            val headerSize = 28 + offsets.size * 4
            val out = ByteArrayOutputStream()
            u2(out, 0x0001); u2(out, 0x001C); u4(out, headerSize + payload.size)
            u4(out, strings.size); u4(out, 0)
            u4(out, 0)                       // flags: UTF-16
            u4(out, headerSize); u4(out, 0)  // stringsStart, stylesStart
            offsets.forEach { u4(out, it) }
            out.write(payload)
            return out.toByteArray()
        }

        private fun u2(o: ByteArrayOutputStream, v: Int) {
            o.write(v and 0xFF); o.write((v shr 8) and 0xFF)
        }

        private fun u4(o: ByteArrayOutputStream, v: Int) {
            o.write(v and 0xFF); o.write((v shr 8) and 0xFF)
            o.write((v shr 16) and 0xFF); o.write((v shr 24) and 0xFF)
        }
    }

    /** A manifest with a mix of guarded and unguarded components. */
    private fun sampleManifest(): ByteArray {
        val b = AxmlBuilder()
        b.start("manifest", mapOf("package" to "com.example.app", "versionName" to "1.4.2"))
        b.start("uses-sdk", mapOf("minSdkVersion" to "28", "targetSdkVersion" to "34"))
        b.end("uses-sdk")
        b.start("uses-permission", mapOf("name" to "android.permission.INTERNET"))
        b.end("uses-permission")
        b.start("uses-permission", mapOf("name" to "android.permission.RECEIVE_SMS"))
        b.end("uses-permission")
        b.start("application", mapOf("debuggable" to "true", "usesCleartextTraffic" to "true"))

        // Exported by an explicit attribute, with no permission.
        b.start("activity", mapOf("name" to ".MainActivity", "exported" to "true"))
        b.start("intent-filter")
        b.start("action", mapOf("name" to "android.intent.action.MAIN"))
        b.end("action")
        b.start("data", mapOf("scheme" to "https"))
        b.end("data")
        b.end("intent-filter")
        b.end("activity")

        // Exported but guarded by a permission.
        b.start("service", mapOf("name" to ".SyncService", "exported" to "true",
            "permission" to "com.example.PRIVATE"))
        b.end("service")

        // No exported attribute, but has an intent filter -> exported by default.
        b.start("receiver", mapOf("name" to ".BootReceiver"))
        b.start("intent-filter")
        b.start("action", mapOf("name" to "android.intent.action.BOOT_COMPLETED"))
        b.end("action")
        b.end("intent-filter")
        b.end("receiver")

        b.start("provider", mapOf("name" to ".DataProvider", "exported" to "true"))
        b.end("provider")

        b.end("application")
        b.end("manifest")
        return b.build()
    }

    // ---- parsing -----------------------------------------------------------

    @Test
    fun `recognises binary xml`() {
        assertTrue(AxmlParser.isBinaryXml(sampleManifest()))
        assertFalse(AxmlParser.isBinaryXml("<manifest/>".toByteArray()))
        assertFalse(AxmlParser.isBinaryXml(ByteArray(4)))
    }

    @Test
    fun `reads package metadata`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        assertTrue(e.complete)
        assertEquals("com.example.app", e.packageName)
        assertEquals("1.4.2", e.versionName)
        assertEquals(28, e.minSdk)
        assertEquals(34, e.targetSdk)
    }

    @Test
    fun `reads application flags`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        assertTrue(e.debuggable)
        assertEquals(true, e.usesCleartextTraffic)
    }

    @Test
    fun `reads requested permissions`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        assertTrue(e.permissions.contains("android.permission.INTERNET"))
        assertTrue(e.permissions.contains("android.permission.RECEIVE_SMS"))
    }

    @Test
    fun `finds every component type`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        assertEquals(1, e.ofType("activity").size)
        assertEquals(1, e.ofType("service").size)
        assertEquals(1, e.ofType("receiver").size)
        assertEquals(1, e.ofType("provider").size)
    }

    // ---- the export defaults, which is where real holes hide ---------------

    @Test
    fun `a permission-guarded export is not counted as unprotected`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())
        val service = e.ofType("service").single()

        assertTrue(service.exported)
        assertEquals("com.example.PRIVATE", service.permission)
        assertFalse(service.unprotected)
    }

    @Test
    fun `a component with an intent filter is exported by default`() {
        // Android's own rule. Assuming false here would hide the single most
        // common accidental exposure in real apps.
        val e = ComponentAnalyzer.analyze(sampleManifest())
        val receiver = e.ofType("receiver").single()

        assertTrue(receiver.exported)
        assertNull(receiver.permission)
        assertTrue(receiver.unprotected)
    }

    @Test
    fun `counts unprotected exports`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        // MainActivity, BootReceiver, DataProvider -- the guarded service is excluded.
        assertEquals(3, e.exportedUnprotected.size)
    }

    @Test
    fun `attaches intent actions and schemes to their component`() {
        val e = ComponentAnalyzer.analyze(sampleManifest())

        assertTrue(e.ofType("activity").single().actions.contains("android.intent.action.MAIN"))
        assertTrue(e.ofType("receiver").single().actions.contains("android.intent.action.BOOT_COMPLETED"))
        assertTrue(e.deepLinkSchemes.contains("https"))
    }

    // ---- robustness --------------------------------------------------------

    @Test
    fun `plain text xml yields nothing rather than garbage`() {
        val e = ComponentAnalyzer.analyze("<manifest package=\"com.x\"/>".toByteArray())

        assertFalse(e.complete)
        assertTrue(e.components.isEmpty())
    }

    @Test
    fun `a truncated manifest fails closed`() {
        val full = sampleManifest()

        assertFalse(ComponentAnalyzer.analyze(full.copyOf(20)).complete)
        assertFalse(ComponentAnalyzer.analyze(ByteArray(0)).complete)
    }

    @Test
    fun `a corrupted chunk size does not hang the parser`() {
        // A zero or backwards chunk size would loop forever if unchecked.
        val m = sampleManifest()
        m[12] = 0; m[13] = 0; m[14] = 0; m[15] = 0

        ComponentAnalyzer.analyze(m) // must return, not spin
    }

    // ---- rule integration --------------------------------------------------

    @Test
    fun `component rules fire from a parsed manifest`() {
        val evidence = ScanEvidence(
            components = ComponentAnalyzer.analyze(sampleManifest()),
            permissions = setOf("Accessibility"),
            deepComplete = true
        )
        val rules = listOf(
            Rule(id = "DBG", name = "debuggable", category = "pua", severity = "medium",
                score = 25, description = "d", manifestDebuggable = true),
            Rule(id = "WIDE", name = "wide surface", category = "pua", severity = "medium",
                score = 20, description = "d", exportedUnprotectedMin = 3),
            Rule(id = "PROV", name = "provider", category = "pua", severity = "medium",
                score = 25, description = "d", exportedUnprotectedType = "provider"),
            Rule(id = "BOOT", name = "boot", category = "trojan", severity = "medium",
                score = 20, description = "d",
                receiverActionsAny = listOf("BOOT_COMPLETED")),
            Rule(id = "LINK", name = "deep link", category = "trojan", severity = "high",
                score = 35, description = "d",
                deepLinkSchemeAny = listOf("https"), permissionsAny = listOf("Accessibility"))
        )

        assertEquals(5, RuleEngine.evaluate(evidence, rules).size)
    }

    @Test
    fun `an unparsed manifest satisfies no component condition`() {
        // ComponentEvidence.NONE has debuggable=false and no components, so a
        // naive check would read an unreadable manifest as a clean one.
        val evidence = ScanEvidence(components = ComponentEvidence.NONE, deepComplete = true)
        val rules = listOf(
            Rule(id = "DBG", name = "n", category = "c", severity = "medium",
                score = 25, description = "d", manifestDebuggable = true),
            Rule(id = "WIDE", name = "n", category = "c", severity = "medium",
                score = 20, description = "d", exportedUnprotectedMin = 1),
            Rule(id = "PROV", name = "n", category = "c", severity = "medium",
                score = 25, description = "d", exportedUnprotectedType = "provider"),
            Rule(id = "CT", name = "n", category = "c", severity = "low",
                score = 10, description = "d", manifestCleartext = true)
        )

        assertTrue(RuleEngine.evaluate(evidence, rules).isEmpty())
    }

    @Test
    fun `a fired component rule names the offending component`() {
        val evidence = ScanEvidence(
            components = ComponentAnalyzer.analyze(sampleManifest()), deepComplete = true
        )
        val rule = Rule(
            id = "PROV", name = "n", category = "c", severity = "medium",
            score = 25, description = "d", exportedUnprotectedType = "provider"
        )

        val hit = RuleEngine.evaluate(evidence, listOf(rule)).single()

        assertTrue(hit.matchedStrings.any { it.contains("DataProvider") })
    }
}
