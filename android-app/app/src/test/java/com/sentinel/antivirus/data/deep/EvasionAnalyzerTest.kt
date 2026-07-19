package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers anti-evasion analysis.
 *
 * The risk in this analyzer is the opposite of the IOC extractor's. There the
 * danger was reporting noise; here it is reporting *normality*. Obfuscation,
 * commercial packing and emulator checks all ship in legitimate apps, so a test
 * suite that only proves "the bad thing is detected" would pass while the
 * analyzer flagged half the Play Store. The negative cases below are the ones
 * that keep this usable.
 */
class EvasionAnalyzerTest {

    private fun entry(
        name: String,
        size: Long = 4096,
        compressed: Long = 1024,
        magic: ByteArray = ByteArray(0)
    ) = ArchiveEntryFacts(name, size, compressed, magic)

    private val DEX_MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
    private val ELF_MAGIC = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)
    private val ZIP_MAGIC = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
    private val PNG_MAGIC =
        byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)

    /** A plain, honest APK layout. Nothing here should ever be a finding. */
    private fun benignArchive() = listOf(
        entry("classes.dex", magic = DEX_MAGIC),
        entry("lib/arm64-v8a/libnative.so", magic = ELF_MAGIC),
        entry("res/drawable/icon.png", magic = PNG_MAGIC),
        entry("AndroidManifest.xml"),
        entry("META-INF/CERT.RSA"),
        entry("resources.arsc")
    )

    // ---- absent evidence is not clean evidence -----------------------------

    @Test
    fun `an unreadable archive reports incomplete, not clean`() {
        val result = EvasionAnalyzer.analyze(emptyList(), emptySet())

        // Every boolean on NONE is false. The rule engine must never read that
        // as "no packer, no bomb, no hidden code" -- it is "we did not look".
        assertFalse(result.complete)
        assertFalse(result.packed)
        assertFalse(result.zipBomb)
    }

    @Test
    fun `a walked archive reports complete even when nothing is found`() {
        val result = EvasionAnalyzer.analyze(benignArchive(), emptySet())

        assertTrue(result.complete)
        assertFalse(result.packed)
        assertFalse(result.zipBomb)
        assertTrue(result.hiddenPayloads.isEmpty())
        assertTrue(result.malformed.isEmpty())
    }

    // ---- packers -----------------------------------------------------------

    @Test
    fun `a packer marker names the product`() {
        val entries = benignArchive() + entry("lib/armeabi-v7a/libjiagu.so", magic = ELF_MAGIC)

        val result = EvasionAnalyzer.analyze(entries, emptySet())

        assertTrue(result.packed)
        assertEquals(listOf("Jiagu (Qihoo 360)"), result.packers)
    }

    @Test
    fun `two markers from one vendor report the vendor once`() {
        // Bangcle ships several markers. Reporting "Bangcle, Bangcle, Bangcle"
        // in the user-facing reason would read as three separate findings.
        val entries = benignArchive() +
            entry("lib/arm64-v8a/libsecexe.so", magic = ELF_MAGIC) +
            entry("lib/arm64-v8a/libsecmain.so", magic = ELF_MAGIC) +
            entry("assets/bangcle_classes.jar", magic = ZIP_MAGIC)

        val result = EvasionAnalyzer.analyze(entries, emptySet())

        assertEquals(listOf("Bangcle"), result.packers)
    }

    @Test
    fun `an ordinary native library is not a packer`() {
        val entries = benignArchive() +
            entry("lib/arm64-v8a/libsqlite.so", magic = ELF_MAGIC) +
            entry("lib/arm64-v8a/libcrypto.so", magic = ELF_MAGIC)

        assertFalse(EvasionAnalyzer.analyze(entries, emptySet()).packed)
    }

    // ---- hidden payloads ---------------------------------------------------

    @Test
    fun `code at a declared path is not hidden`() {
        // classes.dex at the root and .so under lib/ are exactly where Android
        // loads code from. Flagging them would flag every app ever built.
        val result = EvasionAnalyzer.analyze(benignArchive(), emptySet())

        assertTrue(result.hiddenPayloads.isEmpty())
    }

    @Test
    fun `a dex disguised as an image is caught by its magic`() {
        // The extension is a claim; the header is the fact.
        val entries = benignArchive() + entry("res/raw/config.png", magic = DEX_MAGIC)

        val payloads = EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads

        assertEquals(1, payloads.size)
        assertEquals("dex", payloads[0].format)
        assertEquals("res/raw/config.png", payloads[0].entry)
    }

    @Test
    fun `a native binary outside lib is reported`() {
        val entries = benignArchive() + entry("assets/payload.bin", magic = ELF_MAGIC)

        val payloads = EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads

        assertEquals(1, payloads.size)
        assertEquals("elf", payloads[0].format)
    }

    @Test
    fun `a nested archive under assets is reported`() {
        val entries = benignArchive() + entry("assets/update.dat", magic = ZIP_MAGIC)

        val payloads = EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads

        assertEquals(1, payloads.size)
        assertEquals("zip", payloads[0].format)
    }

    @Test
    fun `a jar at the root is not treated as a nested payload`() {
        // Split APKs and bundled libraries legitimately ship archives outside
        // assets/ and res/. Only the dropper locations count.
        val entries = benignArchive() + entry("kotlin/kotlin.kotlin_builtins", magic = ZIP_MAGIC)

        assertTrue(EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads.isEmpty())
    }

    @Test
    fun `a real image is not a payload`() {
        val entries = benignArchive() + entry("res/drawable/splash.png", magic = PNG_MAGIC)

        assertTrue(EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads.isEmpty())
    }

    @Test
    fun `an entry with no magic read is not guessed at`() {
        val entries = benignArchive() + entry("assets/unknown.dat")

        assertTrue(EvasionAnalyzer.analyze(entries, emptySet()).hiddenPayloads.isEmpty())
    }

    // ---- archive abuse -----------------------------------------------------

    @Test
    fun `normal compression is not a bomb`() {
        // DEFLATE on code and resources lands between 2:1 and 10:1.
        val entries = listOf(
            entry("classes.dex", size = 8_000_000, compressed = 2_000_000, magic = DEX_MAGIC),
            entry("resources.arsc", size = 1_000_000, compressed = 120_000)
        )

        val result = EvasionAnalyzer.analyze(entries, emptySet())

        assertFalse(result.zipBomb)
        assertTrue(result.maxCompressionRatio < 10.0)
    }

    @Test
    fun `an absurd compression ratio is a bomb`() {
        val entries = benignArchive() +
            entry("assets/data.bin", size = 1_000_000_000, compressed = 1024)

        assertTrue(EvasionAnalyzer.analyze(entries, emptySet()).zipBomb)
    }

    @Test
    fun `many entries that unpack to gigabytes are a bomb`() {
        // The other bomb shape: no single entry is suspicious, but the total is.
        val entries = (1..50).map {
            entry("assets/chunk$it.bin", size = 100L * 1024 * 1024, compressed = 40L * 1024 * 1024)
        }

        val result = EvasionAnalyzer.analyze(entries, emptySet())

        assertTrue(result.zipBomb)
        assertTrue(result.maxCompressionRatio < 500.0) // caught by total, not ratio
    }

    @Test
    fun `a tiny entry cannot trigger the ratio check`() {
        // A 40-byte file compressing to 1 byte is a 40:1 ratio and means nothing.
        val entries = benignArchive() + entry("assets/flag", size = 40, compressed = 1)

        val result = EvasionAnalyzer.analyze(entries, emptySet())

        assertFalse(result.zipBomb)
        assertTrue(result.maxCompressionRatio < 40.0)
    }

    @Test
    fun `duplicate entry names are malformed`() {
        // Two entries with one name let the verifier and the installer read
        // different bytes for the same path -- the Master Key bug shape.
        val entries = benignArchive() + entry("classes.dex", magic = DEX_MAGIC)

        val malformed = EvasionAnalyzer.analyze(entries, emptySet()).malformed

        assertNotNull(malformed.firstOrNull { it.contains("duplicate") })
    }

    @Test
    fun `path traversal is malformed`() {
        val entries = benignArchive() + entry("../../etc/passwd")

        val malformed = EvasionAnalyzer.analyze(entries, emptySet()).malformed

        assertNotNull(malformed.firstOrNull { it.contains("traversal") })
    }

    @Test
    fun `an absolute path is malformed`() {
        val entries = benignArchive() + entry("/system/bin/su")

        assertTrue(EvasionAnalyzer.analyze(entries, emptySet()).malformed.isNotEmpty())
    }

    // ---- sandbox and security-product awareness ----------------------------

    @Test
    fun `emulator markers are collected`() {
        val strings = setOf(
            "ro.kernel.qemu",
            "/dev/qemu_pipe",
            "goldfish",
            "some.ordinary.Class"
        )

        val checks = EvasionAnalyzer.analyze(benignArchive(), strings).emulatorChecks

        assertEquals(3, checks.size)
    }

    @Test
    fun `ordinary strings are not emulator markers`() {
        val strings = setOf(
            "androidx.core.app.NotificationCompat",
            "https://api.example.com/v1",
            "generic error",
            "android.permission.INTERNET"
        )

        assertTrue(EvasionAnalyzer.analyze(benignArchive(), strings).emulatorChecks.isEmpty())
    }

    @Test
    fun `security product packages are collected`() {
        val strings = setOf(
            "com.avast.android.mobilesecurity",
            "com.kaspersky.security",
            "com.example.app"
        )

        val checks = EvasionAnalyzer.analyze(benignArchive(), strings).antivirusChecks

        assertEquals(2, checks.size)
    }

    @Test
    fun `this engine's own package is a marker`() {
        // An app looking for us by name is the loudest signal available.
        val strings = setOf("com.sentinel.antivirus")

        val checks = EvasionAnalyzer.analyze(benignArchive(), strings).antivirusChecks

        assertEquals(listOf("com.sentinel.antivirus"), checks)
    }

    // ---- obfuscation scoring -----------------------------------------------

    @Test
    fun `a small class sample scores zero`() {
        // A ratio over five classes is arithmetic, not evidence.
        val strings = (1..5).map { "La;" }.toSet() + setOf("Lb;", "Lc;")

        assertEquals(0, EvasionAnalyzer.analyze(benignArchive(), strings).obfuscationScore)
    }

    @Test
    fun `meaningful class names score low`() {
        val strings = (1..40).map { "Lcom/example/app/PaymentProcessor$it;" }.toSet()

        val result = EvasionAnalyzer.analyze(benignArchive(), strings)

        assertEquals(0, result.obfuscationScore)
        assertEquals(0.0, result.shortNameRatio, 0.001)
    }

    @Test
    fun `single letter class names score as obfuscated`() {
        val strings = (1..40).map { "Lcom/example/${('a' + it % 26)}$it/a;" }.toSet()

        val result = EvasionAnalyzer.analyze(benignArchive(), strings)

        assertTrue(result.obfuscationScore > 0)
        assertTrue(result.shortNameRatio > 0.9)
    }

    @Test
    fun `framework classes do not dilute the ratio`() {
        // The app cannot rename androidx. Counting those classes would let a
        // fully obfuscated app hide behind the size of its dependencies.
        val obfuscated = (1..30).map { "Lcom/example/$it/a;" }.toSet()
        val framework = (1..300).map { "Landroidx/core/widget/NestedScrollView$it;" }.toSet()

        val alone = EvasionAnalyzer.analyze(benignArchive(), obfuscated).shortNameRatio
        val diluted = EvasionAnalyzer.analyze(benignArchive(), obfuscated + framework).shortNameRatio

        assertEquals(alone, diluted, 0.001)
    }

    @Test
    fun `non-ascii identifiers score higher than short ones`() {
        // Short names are a build setting. Non-ASCII identifiers are a
        // deliberate choice aimed at breaking analysis tooling.
        val short = (1..40).map { "Lcom/example/$it/a;" }.toSet()
        val unicode = (1..40).map { "Lcom/example/$it/İıſ$it;" }.toSet()

        val shortScore = EvasionAnalyzer.analyze(benignArchive(), short).obfuscationScore
        val unicodeScore = EvasionAnalyzer.analyze(benignArchive(), unicode).obfuscationScore

        assertTrue("unicode $unicodeScore should exceed short $shortScore", unicodeScore > shortScore)
    }

    @Test
    fun `pure minification cannot exceed 60`() {
        // The shipped rule uses a threshold of 65 specifically to sit above this
        // ceiling. If the scoring weights change so that ordinary ProGuard
        // output crosses 60, that rule silently starts matching every release
        // build on the device -- so the ceiling is pinned here rather than left
        // as an implicit property of the formula.
        val fullyMinified = (1..200).map { "Lcom/example/shop/${('a' + it % 26)}/a;" }.toSet()

        val result = EvasionAnalyzer.analyze(benignArchive(), fullyMinified)

        assertEquals(1.0, result.shortNameRatio, 0.001)
        assertEquals(0.0, result.unicodeNameRatio, 0.001)
        assertTrue(
            "pure minification scored ${result.obfuscationScore}, must stay <= 60",
            result.obfuscationScore <= 60
        )
    }

    @Test
    fun `non-ascii renaming clears the rule threshold`() {
        // The other side of the same boundary: a score above 60 can only come
        // from the unicode term, so anything past it is a deliberate choice.
        val unicodeRenamed = (1..60).map { "Lcom/a/$it/İı;" }.toSet()

        assertTrue(EvasionAnalyzer.analyze(benignArchive(), unicodeRenamed).obfuscationScore > 65)
    }

    @Test
    fun `non-class strings are ignored by the scorer`() {
        val strings = setOf(
            "https://example.com",
            "a",
            "ab",
            "some plain sentence",
            "Lcom/example/Foo" // no trailing semicolon -- not a descriptor
        )

        assertEquals(0, EvasionAnalyzer.analyze(benignArchive(), strings).obfuscationScore)
    }

    // ---- the single-pass contract ------------------------------------------

    @Test
    fun `magic is not read for inert or already-parsed entries`() {
        // The inspector reads headers during the archive walk. Reading them for
        // every entry would double the cost of a scan to learn nothing about a
        // font file, and re-checking classes.dex proves nothing the DEX parser
        // has not already established.
        assertFalse(EvasionAnalyzer.wantsMagic("res/drawable/icon.png", 4096))
        assertFalse(EvasionAnalyzer.wantsMagic("res/font/roboto.ttf", 4096))
        assertFalse(EvasionAnalyzer.wantsMagic("classes.dex", 4096))
        assertFalse(EvasionAnalyzer.wantsMagic("AndroidManifest.xml", 4096))
        assertFalse(EvasionAnalyzer.wantsMagic("META-INF/CERT.RSA", 4096))
        assertFalse(EvasionAnalyzer.wantsMagic("assets/empty", 2))
    }

    @Test
    fun `magic is read for anything that could hold code`() {
        assertTrue(EvasionAnalyzer.wantsMagic("assets/payload.dat", 4096))
        assertTrue(EvasionAnalyzer.wantsMagic("res/raw/config", 4096))
        assertTrue(EvasionAnalyzer.wantsMagic("lib/arm64-v8a/libfoo.so", 4096))
        assertTrue(EvasionAnalyzer.wantsMagic("assets/nested.jar", 4096))
    }
}
