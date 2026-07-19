package com.sentinel.antivirus.data.deep

import java.io.File
import java.util.zip.ZipFile
import kotlin.math.ln
import kotlin.math.min

/**
 * Everything the deep scan learned by opening an APK.
 *
 * This is evidence, not a verdict. Nothing here says "malicious" — it says what
 * is *in* the file. Judging is [com.sentinel.antivirus.data.deep.RuleEngine]'s
 * job, and keeping the two apart is what lets rules change without touching the
 * parser.
 */
data class DeepEvidence(
    /** Class/method names, URLs, and literals from every dex in the archive. */
    val strings: Set<String>,
    /** Names of native libraries under lib/ (.so files). Code we cannot inspect. */
    val nativeLibs: List<String>,
    /** Highest Shannon entropy of any single entry, 0..8 bits/byte. */
    val maxEntropy: Double,
    /** Entry with that entropy — usually where a packed payload hides. */
    val highestEntropyEntry: String?,
    val dexCount: Int,
    val entryCount: Int,
    /** False when the APK could not be opened or held no readable DEX. */
    val complete: Boolean,
    /** Methods the code links against, resolved from the DEX reference tables. */
    val apiCalls: Set<String> = emptySet(),
    /** What the signing certificate says about who built this. */
    val certificate: CertificateEvidence = CertificateEvidence.NONE,
    /** Network and filesystem indicators recovered from the strings. */
    val ioc: IocEvidence = IocEvidence.NONE,
    /** Components, permissions and flags from the compiled manifest. */
    val components: ComponentEvidence = ComponentEvidence.NONE,
    /** Imported/exported symbols from bundled native libraries. */
    val native: NativeEvidence = NativeEvidence.NONE,
    /** Packing, obfuscation, hidden payloads and archive abuse. */
    val evasion: EvasionEvidence = EvasionEvidence.NONE
) {
    companion object {
        /** Nothing was learned. Callers must treat this as unknown, not clean. */
        val FAILED = DeepEvidence(emptySet(), emptyList(), 0.0, null, 0, 0, complete = false)
    }
}

/**
 * Opens an APK and collects evidence for the deep scan.
 *
 * An APK is a ZIP, so this needs only `java.util.zip` — no dependency, and it
 * works on a file the user picked as well as an installed app's APK.
 *
 * Every limit here exists because this parses hostile input. A malformed or
 * deliberately hostile archive (a zip bomb, a 2 GB dex, 100k entries) must make
 * the scan give up, not take the app down with it.
 */
object ApkInspector {

    private const val MAX_ENTRIES = 5_000
    private const val MAX_DEX_BYTES = 64 * 1024 * 1024
    private const val MAX_DEX_FILES = 16
    private const val ENTROPY_SAMPLE = 1024 * 1024
    private const val MAX_NATIVE_LIBS = 6
    private const val MAX_NATIVE_BYTES = 32L * 1024 * 1024

    /** Enough to identify dex, ELF and zip headers. Nothing more is needed. */
    private const val MAGIC_BYTES = 8

    fun inspect(apk: File): DeepEvidence = try {
        val body = ZipFile(apk).use { zip -> collect(zip) }
        // Read in its own pass: the certificate lives in META-INF and is worth
        // having even when the DEX walk fails, so one must not sink the other.
        body.copy(certificate = CertificateAnalyzer.analyze(apk))
    } catch (_: Exception) {
        // Not a zip, truncated, or unreadable. We learned nothing.
        DeepEvidence.FAILED
    }

    private fun collect(zip: ZipFile): DeepEvidence {
        val strings = LinkedHashSet<String>()
        val apiCalls = LinkedHashSet<String>()
        val nativeLibs = mutableListOf<String>()
        var maxEntropy = 0.0
        var entropyEntry: String? = null
        var dexCount = 0
        var entryCount = 0
        var sawDex = false
        var components = ComponentEvidence.NONE
        var native = NativeEvidence.NONE
        var nativeParsed = 0
        val archive = mutableListOf<ArchiveEntryFacts>()

        val entries = zip.entries()
        while (entries.hasMoreElements() && entryCount < MAX_ENTRIES) {
            val entry = entries.nextElement()
            entryCount++
            if (entry.isDirectory) continue
            val name = entry.name

            // Recorded before anything is inflated. A zip bomb has to be caught
            // from the header, since noticing it after decompression is noticing
            // it too late.
            archive += ArchiveEntryFacts(
                name = name,
                size = entry.size,
                compressedSize = entry.compressedSize,
                magic = if (EvasionAnalyzer.wantsMagic(name, entry.size)) readMagic(zip, entry)
                else ByteArray(0)
            )

            when {
                name.startsWith("classes") && name.endsWith(".dex") -> {
                    if (dexCount >= MAX_DEX_FILES) continue
                    if (entry.size > MAX_DEX_BYTES) continue
                    dexCount++
                    val bytes = runCatching { zip.getInputStream(entry).use { it.readBytes() } }
                        .getOrNull() ?: continue
                    val extracted = DexStrings.extract(bytes)
                    if (extracted.isNotEmpty()) sawDex = true
                    strings.addAll(extracted)
                    // The dex is already in memory; resolving its method table
                    // here avoids reading and inflating the entry a second time.
                    val structure = DexAnalyzer.analyze(bytes)
                    if (structure.complete) apiCalls.addAll(structure.apiCalls)
                }

                name.startsWith("lib/") && name.endsWith(".so") -> {
                    nativeLibs.add(name.substringAfterLast('/'))
                    // An APK ships the same library once per ABI, so parsing
                    // every copy repeats identical work for no new evidence.
                    if (nativeParsed < MAX_NATIVE_LIBS && entry.size <= MAX_NATIVE_BYTES) {
                        runCatching { zip.getInputStream(entry).use { it.readBytes() } }
                            .getOrNull()
                            ?.let {
                                val parsed = ElfAnalyzer.analyze(it)
                                if (parsed.complete) {
                                    native += parsed
                                    nativeParsed++
                                }
                            }
                    }
                }

                // The manifest is compiled binary XML, so a downloaded APK can
                // only be understood by parsing it here -- PackageManager can
                // describe installed apps, not a file the user just picked.
                name == "AndroidManifest.xml" -> {
                    runCatching { zip.getInputStream(entry).use { it.readBytes() } }
                        .getOrNull()
                        ?.let { components = ComponentAnalyzer.analyze(it) }
                }
            }

            // Packers and encrypted payloads look like noise. Compressed data
            // does too, so this is a hint to weigh, never a verdict on its own.
            if (entry.size in 4_096..ENTROPY_SAMPLE.toLong()) {
                val e = runCatching {
                    zip.getInputStream(entry).use { entropyOf(it.readBytes()) }
                }.getOrDefault(0.0)
                if (e > maxEntropy) {
                    maxEntropy = e
                    entropyEntry = name
                }
            }
        }

        return DeepEvidence(
            strings = strings,
            nativeLibs = nativeLibs,
            maxEntropy = maxEntropy,
            highestEntropyEntry = entropyEntry,
            dexCount = dexCount,
            entryCount = entryCount,
            complete = sawDex,
            apiCalls = apiCalls,
            // Derived from the strings we already hold, so this costs one pass
            // rather than a second read of every dex.
            ioc = IocExtractor.extract(strings),
            components = components,
            native = native,
            evasion = EvasionAnalyzer.analyze(archive, strings)
        )
    }

    /**
     * First few bytes of an entry, or empty when they cannot be read.
     *
     * Reading the header does not inflate the entry, so this stays cheap even on
     * an archive that claims a huge uncompressed size.
     */
    private fun readMagic(zip: ZipFile, entry: java.util.zip.ZipEntry): ByteArray = runCatching {
        zip.getInputStream(entry).use { input ->
            val buf = ByteArray(MAGIC_BYTES)
            val read = input.read(buf)
            if (read <= 0) ByteArray(0) else buf.copyOf(read)
        }
    }.getOrDefault(ByteArray(0))

    /**
     * Shannon entropy in bits per byte, 0..8.
     *
     * Plain text and code sit around 4-6. Encrypted or compressed data pushes
     * toward 8, because every byte value becomes equally likely. A dropper
     * hiding a payload in `assets/` shows up here.
     */
    fun entropyOf(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        val n = min(bytes.size, ENTROPY_SAMPLE)
        for (i in 0 until n) counts[bytes[i].toInt() and 0xFF]++

        var entropy = 0.0
        for (c in counts) {
            if (c == 0) continue
            val p = c.toDouble() / n
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }
}
