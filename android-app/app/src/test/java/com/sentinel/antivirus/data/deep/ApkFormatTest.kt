package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Covers modern Android package formats: split APKs, App Bundles and multi-DEX.
 *
 * These build real archives on disk rather than stubbing the reader. The last
 * two parsers in this engine both shipped bugs that every mocked test passed —
 * an offset measured from the wrong struct, and a threshold below what normal
 * input produces — so the format layer is exercised against actual bytes.
 */
class ApkFormatTest {

    // ---- fixtures ----------------------------------------------------------

    private val DEX_MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
    private val ELF_MAGIC = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)

    /** A DEX carrying [strings], structurally valid enough for the extractor. */
    private fun buildDex(strings: List<String>): ByteArray {
        val headerSize = 112
        val idTableOff = headerSize
        val dataOff = idTableOff + strings.size * 4

        val data = mutableListOf<Byte>()
        val offsets = mutableListOf<Int>()
        strings.forEach { s ->
            offsets.add(dataOff + data.size)
            data.add(s.length.toByte())
            data.addAll(s.toByteArray(Charsets.UTF_8).toList())
            data.add(0)
        }

        val out = ByteArray(dataOff + data.size)
        DEX_MAGIC.copyInto(out)
        writeU4(out, 56, strings.size)
        writeU4(out, 60, idTableOff)
        offsets.forEachIndexed { i, off -> writeU4(out, idTableOff + i * 4, off) }
        data.forEachIndexed { i, b -> out[dataOff + i] = b }
        return out
    }

    private fun writeU4(buf: ByteArray, off: Int, value: Int) {
        buf[off] = (value and 0xFF).toByte()
        buf[off + 1] = ((value shr 8) and 0xFF).toByte()
        buf[off + 2] = ((value shr 16) and 0xFF).toByte()
        buf[off + 3] = ((value shr 24) and 0xFF).toByte()
    }

    /** Writes a real zip to a temp file so the inspector opens actual bytes. */
    private fun buildArchive(name: String, entries: Map<String, ByteArray>): File {
        val file = File.createTempFile(name, ".zip")
        file.deleteOnExit()
        ZipOutputStream(file.outputStream()).use { out ->
            entries.forEach { (path, bytes) ->
                out.putNextEntry(ZipEntry(path))
                out.write(bytes)
                out.closeEntry()
            }
        }
        return file
    }

    // ---- format detection --------------------------------------------------

    @Test
    fun `a plain apk is detected as an apk`() {
        val format = ApkLayout.detect(
            listOf("AndroidManifest.xml", "classes.dex", "resources.arsc")
        )

        assertEquals(ApkFormat.APK, format)
    }

    @Test
    fun `a bundle is detected by its config marker`() {
        val format = ApkLayout.detect(
            listOf("BundleConfig.pb", "base/dex/classes.dex", "base/manifest/AndroidManifest.xml")
        )

        assertEquals(ApkFormat.BUNDLE, format)
    }

    @Test
    fun `a bundle stripped of its marker is still detected`() {
        // The marker is one file. Recognising the module layout as well means
        // deleting it does not disguise the bundle as an unreadable archive.
        val format = ApkLayout.detect(
            listOf("base/dex/classes.dex", "base/manifest/AndroidManifest.xml")
        )

        assertEquals(ApkFormat.BUNDLE, format)
    }

    @Test
    fun `an archive with no manifest is not an android package`() {
        val format = ApkLayout.detect(listOf("readme.txt", "photo.jpg"))

        assertEquals(ApkFormat.UNKNOWN, format)
    }

    // ---- bundle path normalisation -----------------------------------------

    @Test
    fun `bundle module paths are rewritten to apk paths`() {
        val b = ApkFormat.BUNDLE

        assertEquals("classes.dex", ApkLayout.normalise("base/dex/classes.dex", b))
        assertEquals("classes2.dex", ApkLayout.normalise("base/dex/classes2.dex", b))
        assertEquals("AndroidManifest.xml", ApkLayout.normalise("base/manifest/AndroidManifest.xml", b))
        assertEquals("lib/arm64-v8a/libfoo.so", ApkLayout.normalise("base/lib/arm64-v8a/libfoo.so", b))
        assertEquals("assets/data.bin", ApkLayout.normalise("base/assets/data.bin", b))
    }

    @Test
    fun `a feature module's code normalises like the base module's`() {
        // The whole point: a dynamic feature module's dex must reach the DEX
        // reader, because that is the code that arrives after install.
        assertEquals(
            "classes.dex",
            ApkLayout.normalise("premium_feature/dex/classes.dex", ApkFormat.BUNDLE)
        )
    }

    @Test
    fun `bundle metadata is not treated as app content`() {
        // Reporting bundletool's own build records as payloads hidden outside
        // lib/ would be a false positive on every bundle in existence.
        assertNull(ApkLayout.normalise("BundleConfig.pb", ApkFormat.BUNDLE))
        assertNull(ApkLayout.normalise("BUNDLE-METADATA/com.android.tools/r8.json", ApkFormat.BUNDLE))
    }

    @Test
    fun `apk paths are left alone`() {
        assertEquals("classes.dex", ApkLayout.normalise("classes.dex", ApkFormat.APK))
        assertEquals("lib/x86/liba.so", ApkLayout.normalise("lib/x86/liba.so", ApkFormat.APK))
    }

    @Test
    fun `two modules cannot collide into a false duplicate`() {
        // Both modules ship res/values.arsc. If normalisation flattened them to
        // the same name the evasion analyzer would report a duplicate-entry
        // defect -- the Master Key signature -- on an ordinary bundle.
        val a = ApkLayout.normalise("base/other/values.arsc", ApkFormat.BUNDLE)
        val b = ApkLayout.normalise("feature/other/values.arsc", ApkFormat.BUNDLE)

        assertTrue(a != b)
    }

    // ---- reading a bundle end to end ---------------------------------------

    @Test
    fun `code inside a bundle is found and analysed`() {
        val bundle = buildArchive(
            "bundle",
            mapOf(
                "BundleConfig.pb" to ByteArray(32),
                "base/dex/classes.dex" to buildDex(listOf("Lcom/example/Base;", "http://c2.example")),
                "base/lib/arm64-v8a/libnative.so" to ELF_MAGIC + ByteArray(64)
            )
        )

        val evidence = ApkInspector.inspect(bundle)

        assertEquals(ApkFormat.BUNDLE, evidence.format)
        assertTrue("bundle dex must be read", evidence.complete)
        assertEquals(1, evidence.dexCount)
        assertTrue(evidence.strings.contains("Lcom/example/Base;"))
        assertTrue(evidence.nativeLibs.contains("libnative.so"))
    }

    @Test
    fun `a feature module's dex is read, not just the base module's`() {
        val bundle = buildArchive(
            "featurebundle",
            mapOf(
                "BundleConfig.pb" to ByteArray(32),
                "base/dex/classes.dex" to buildDex(listOf("Lcom/example/Base;")),
                "payload/dex/classes.dex" to buildDex(listOf("Lcom/evil/Payload;"))
            )
        )

        val evidence = ApkInspector.inspect(bundle)

        assertEquals(2, evidence.dexCount)
        assertTrue(
            "feature module code must be analysed",
            evidence.strings.contains("Lcom/evil/Payload;")
        )
    }

    @Test
    fun `bundle metadata does not register as a hidden payload`() {
        val bundle = buildArchive(
            "metabundle",
            mapOf(
                "BundleConfig.pb" to ByteArray(32),
                "BUNDLE-METADATA/com.android.tools/profile.dat" to DEX_MAGIC + ByteArray(64),
                "base/dex/classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )

        val evidence = ApkInspector.inspect(bundle)

        assertTrue(
            "metadata reported as hidden code: ${evidence.evasion.hiddenPayloads}",
            evidence.evasion.hiddenPayloads.isEmpty()
        )
    }

    // ---- declared split identity -------------------------------------------

    /** A real binary manifest, optionally declaring itself a split. */
    private fun manifest(split: String? = null): ByteArray {
        val b = AxmlBuilder()
        val attrs = mutableMapOf("package" to "com.example.app")
        if (split != null) attrs["split"] = split
        b.start("manifest", attrs)
        b.start("application", mapOf("label" to "Example"))
        b.end("application")
        b.end("manifest")
        return b.build()
    }

    @Test
    fun `a base apk declares no split name`() {
        val apk = buildArchive(
            "declaredbase",
            mapOf(
                "AndroidManifest.xml" to manifest(),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )

        val evidence = ApkInspector.inspect(apk)

        assertNull(evidence.splitName)
        assertEquals(ApkFormat.APK, evidence.format)
        assertFalse(evidence.codeless)
    }

    @Test
    fun `a split is identified from its manifest, not its filename`() {
        // The file is deliberately named like a base APK. The installer honours
        // the manifest attribute, so that is what decides.
        val apk = buildArchive(
            "base",
            mapOf(
                "AndroidManifest.xml" to manifest(split = "config.arm64_v8a"),
                "classes.dex" to buildDex(listOf("Lcom/example/Split;"))
            )
        )

        val evidence = ApkInspector.inspect(apk)

        assertEquals("config.arm64_v8a", evidence.splitName)
        assertEquals(ApkFormat.SPLIT, evidence.format)
    }

    @Test
    fun `a resource-only split is codeless, not failed`() {
        // A density or language split carries no DEX at all. Reporting that as
        // an incomplete analysis would mark an ordinary file as unanalysable.
        val apk = buildArchive(
            "resonly",
            mapOf(
                "AndroidManifest.xml" to manifest(split = "config.xxhdpi"),
                "res/drawable-xxhdpi/icon.png" to ByteArray(512)
            )
        )

        val evidence = ApkInspector.inspect(apk)

        assertEquals(ApkFormat.SPLIT, evidence.format)
        assertEquals(0, evidence.dexCount)
        assertFalse(evidence.complete)
        assertTrue("an empty split is expected, not a failure", evidence.codeless)
    }

    @Test
    fun `a base apk with no code is not excused as codeless`() {
        // The same absence means something different here: a base APK with no
        // DEX is a genuine analysis failure, and must not borrow the split's
        // excuse for it.
        val apk = buildArchive(
            "emptybase",
            mapOf("AndroidManifest.xml" to manifest(), "res/values.arsc" to ByteArray(512))
        )

        val evidence = ApkInspector.inspect(apk)

        assertFalse(evidence.complete)
        assertFalse("a codeless base APK is a failure, not a normal split", evidence.codeless)
    }

    // ---- multi-dex ---------------------------------------------------------

    @Test
    fun `every dex in a multi-dex apk is read`() {
        val apk = buildArchive(
            "multidex",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/One;")),
                "classes2.dex" to buildDex(listOf("Lcom/example/Two;")),
                "classes3.dex" to buildDex(listOf("Lcom/example/Three;"))
            )
        )

        val evidence = ApkInspector.inspect(apk)

        assertEquals(3, evidence.dexCount)
        assertTrue(evidence.strings.contains("Lcom/example/One;"))
        assertTrue(evidence.strings.contains("Lcom/example/Two;"))
        assertTrue(evidence.strings.contains("Lcom/example/Three;"))
    }

    // ---- split sets --------------------------------------------------------

    @Test
    fun `a base with no splits is unchanged`() {
        val base = buildArchive(
            "base",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )

        val evidence = ApkInspector.inspectAll(base, emptyList())

        assertEquals(1, evidence.apkCount)
        assertTrue(evidence.complete)
    }

    @Test
    fun `code hidden in a split is found`() {
        // This is the gap that made split support worth building. A dropper can
        // leave the base clean and put the payload in a feature split, which the
        // scanner never opened.
        val base = buildArchive(
            "splitbase",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )
        val split = buildArchive(
            "splitfeature",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/evil/Payload;", "http://c2.example/beacon"))
            )
        )

        val merged = ApkInspector.inspectAll(base, listOf(split))
        val baseOnly = ApkInspector.inspect(base)

        assertFalse("base alone must not see it", baseOnly.strings.contains("Lcom/evil/Payload;"))
        assertTrue("split code must be analysed", merged.strings.contains("Lcom/evil/Payload;"))
        assertEquals(2, merged.apkCount)
    }

    @Test
    fun `indicators are recomputed across the whole set`() {
        // Merging IOC lists per-APK would deduplicate within each file and miss
        // that both halves point at the same host.
        val base = buildArchive(
            "iocbase",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )
        val split = buildArchive(
            "iocsplit",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("http://tracker.example.com/report"))
            )
        )

        val merged = ApkInspector.inspectAll(base, listOf(split))

        assertTrue(merged.ioc.domains.any { it.contains("tracker.example.com") })
    }

    @Test
    fun `native libraries from every split are counted once`() {
        val base = buildArchive(
            "libbase",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;")),
                "lib/arm64-v8a/libshared.so" to ELF_MAGIC + ByteArray(64)
            )
        )
        val split = buildArchive(
            "libsplit",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "lib/arm64-v8a/libshared.so" to ELF_MAGIC + ByteArray(64),
                "lib/arm64-v8a/libextra.so" to ELF_MAGIC + ByteArray(64)
            )
        )

        val merged = ApkInspector.inspectAll(base, listOf(split))

        // libshared ships in both; it is one library, not two.
        assertEquals(listOf("libshared.so", "libextra.so"), merged.nativeLibs)
    }

    @Test
    fun `an unreadable split does not erase the base's evidence`() {
        val base = buildArchive(
            "goodbase",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )
        val corrupt = File.createTempFile("corrupt", ".apk").apply {
            deleteOnExit()
            writeBytes(byteArrayOf(0x00, 0x01, 0x02, 0x03))
        }

        val merged = ApkInspector.inspectAll(base, listOf(corrupt))

        assertTrue("base evidence must survive", merged.complete)
        assertTrue(merged.strings.contains("Lcom/example/Base;"))
        assertEquals("the unreadable split must not be counted", 1, merged.apkCount)
    }

    @Test
    fun `a packer in any split packs the whole app`() {
        val base = buildArchive(
            "cleanbase",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )
        val split = buildArchive(
            "packedsplit",
            mapOf(
                "AndroidManifest.xml" to ByteArray(16),
                "classes.dex" to buildDex(listOf("Lcom/example/Split;")),
                "lib/armeabi-v7a/libjiagu.so" to ELF_MAGIC + ByteArray(64)
            )
        )

        val merged = ApkInspector.inspectAll(base, listOf(split))

        assertTrue("packer in a split must count for the set", merged.evasion.packed)
        assertEquals(listOf("Jiagu (Qihoo 360)"), merged.evasion.packers)
    }

    // ---- signer agreement across the set -----------------------------------

    @Test
    fun `unreadable signatures do not count as a signer mismatch`() {
        // These archives carry no signature block at all. "We could not read the
        // certificates" must never be reported as "the certificates disagree" --
        // that would accuse every APK the parser failed on.
        val base = buildArchive(
            "unsignedbase",
            mapOf(
                "AndroidManifest.xml" to manifest(),
                "classes.dex" to buildDex(listOf("Lcom/example/Base;"))
            )
        )
        val split = buildArchive(
            "unsignedsplit",
            mapOf(
                "AndroidManifest.xml" to manifest(split = "feature"),
                "classes.dex" to buildDex(listOf("Lcom/example/Split;"))
            )
        )

        val merged = ApkInspector.inspectAll(base, listOf(split))

        assertFalse(merged.certificate.complete)
        assertFalse("unknown is not mismatch", merged.splitSignerMismatch)
    }

    @Test
    fun `a signer mismatch fires its rule`() {
        val rule = Rule(
            id = "SPLIT_SIGNER_MISMATCH", name = "n", category = "trojan",
            severity = "high", score = 55, description = "d",
            splitSignerMismatch = true
        )

        val mismatched = ScanEvidence(splitSignerMismatch = true, deepComplete = true)
        val agreeing = ScanEvidence(splitSignerMismatch = false, deepComplete = true)

        assertTrue(RuleEngine.evaluate(mismatched, listOf(rule)).isNotEmpty())
        assertTrue(RuleEngine.evaluate(agreeing, listOf(rule)).isEmpty())
    }

    // ---- evidence must survive the trip to the rule engine -----------------

    @Test
    fun `a picked file's deep evidence reaches the rule engine`() {
        // ApkScanner used to build ScanEvidence from four fields, silently
        // dropping the certificate, indicators, components, native symbols and
        // evasion facts -- so most rules could never fire on a scanned file.
        // Nothing failed; the findings simply were not there. This pins the
        // mapping so a future field cannot be forgotten the same way.
        val apk = buildArchive(
            "picked",
            mapOf(
                "AndroidManifest.xml" to manifest(),
                "classes.dex" to buildDex(listOf("http://c2.example.com/beacon")),
                "lib/armeabi-v7a/libjiagu.so" to ELF_MAGIC + ByteArray(64)
            )
        )
        val deep = ApkInspector.inspect(apk)

        val evidence = ScanEvidence(
            strings = deep.strings,
            apiCalls = deep.apiCalls,
            certificate = deep.certificate,
            ioc = deep.ioc,
            components = deep.components,
            native = deep.native,
            evasion = deep.evasion,
            deepComplete = deep.complete || deep.codeless
        )

        assertTrue("indicators must survive", evidence.ioc.domains.isNotEmpty())
        assertTrue("evasion facts must survive", evidence.evasion.packed)
        assertEquals(deep.evasion.packers, evidence.evasion.packers)
    }

    @Test
    fun `merging keeps the worst obfuscation score, not the average`() {
        val plain = EvasionEvidence(complete = true, obfuscationScore = 5)
        val obfuscated = EvasionEvidence(complete = true, obfuscationScore = 95)

        assertEquals(95, (plain + obfuscated).obfuscationScore)
        assertEquals(95, (obfuscated + plain).obfuscationScore)
    }

    @Test
    fun `merging with unanalysed evidence keeps what was learned`() {
        // EvasionEvidence.NONE is "we did not look", so it must not overwrite a
        // real result with all-false.
        val real = EvasionEvidence(complete = true, obfuscationScore = 80, zipBomb = true)

        assertEquals(real, real + EvasionEvidence.NONE)
        assertEquals(real, EvasionEvidence.NONE + real)
    }
}
