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
    val evasion: EvasionEvidence = EvasionEvidence.NONE,

    /** Sensitive data flowing to an exfiltration point, from bytecode analysis. */
    val taint: TaintEvidence = TaintEvidence.NONE,

    /** Whole APK, split, App Bundle, or not an Android package at all. */
    val format: ApkFormat = ApkFormat.APK,

    /** The split this archive declares itself to be, or null for a base APK. */
    val splitName: String? = null,

    /** How many APKs were merged into this evidence. 1 unless a split set. */
    val apkCount: Int = 1,

    /**
     * A split is signed by a different key than the base APK.
     *
     * Android requires every APK in a set to share one signing key, so this
     * cannot happen by accident — a mismatched split was added to the set after
     * the developer built it. Distinct from [signerChanged] in the orchestrator,
     * which compares one app against its own past; this compares the pieces of a
     * single install against each other.
     */
    val splitSignerMismatch: Boolean = false
) {
    /**
     * True when the absence of code is expected rather than a failure.
     *
     * A density or language split contains resources and nothing else, so
     * [complete] is false for a completely ordinary file. Without this the UI
     * would report "analysis incomplete" on half the apps on a modern device.
     */
    val codeless: Boolean get() = splitName != null && dexCount == 0

    companion object {
        /** Nothing was learned. Callers must treat this as unknown, not clean. */
        val FAILED = DeepEvidence(
            emptySet(), emptyList(), 0.0, null, 0, 0,
            complete = false, format = ApkFormat.UNKNOWN
        )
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

    /** DEX files given the full bytecode walk for taint tracking. */
    private const val MAX_TAINT_DEX = 8

    /** Enough to identify dex, ELF and zip headers. Nothing more is needed. */
    private const val MAGIC_BYTES = 8

    /** Splits beyond this are configuration variants; the evidence repeats. */
    private const val MAX_SPLITS = 8

    fun inspect(apk: File): DeepEvidence = try {
        val body = ZipFile(apk).use { zip -> collect(zip) }
        // Read in its own pass: the certificate lives in META-INF and is worth
        // having even when the DEX walk fails, so one must not sink the other.
        body.copy(certificate = CertificateAnalyzer.analyze(apk))
    } catch (_: Exception) {
        // Not a zip, truncated, or unreadable. We learned nothing.
        DeepEvidence.FAILED
    }

    /**
     * Inspects an installed app across its base APK and every split.
     *
     * A modern app is not one file. Play delivers most installs as a base plus
     * configuration and feature splits, and each split is a full APK that can
     * carry its own DEX and its own native libraries. Scanning only the base is
     * scanning the part an attacker has least reason to use: a dynamic feature
     * module is loaded at runtime, arrives after install, and until now was
     * never opened at all.
     *
     * Evidence is merged into a single verdict because the splits are a single
     * app — the installer refuses to run them apart, so judging them apart would
     * invent a distinction the platform does not make.
     */
    fun inspectAll(base: File, splits: List<File>): DeepEvidence {
        val baseEvidence = inspect(base)
        if (splits.isEmpty()) return baseEvidence

        var merged = baseEvidence
        var count = 1
        for (split in splits.take(MAX_SPLITS)) {
            val evidence = inspect(split)
            // A split we could not read must not erase what the base told us.
            if (evidence.format == ApkFormat.UNKNOWN) continue
            merged = merge(merged, evidence)
            count++
        }
        return merged.copy(apkCount = count)
    }

    private fun merge(a: DeepEvidence, b: DeepEvidence): DeepEvidence {
        val strings = a.strings + b.strings
        return a.copy(
            strings = strings,
            nativeLibs = (a.nativeLibs + b.nativeLibs).distinct(),
            maxEntropy = maxOf(a.maxEntropy, b.maxEntropy),
            highestEntropyEntry =
                if (b.maxEntropy > a.maxEntropy) b.highestEntropyEntry else a.highestEntropyEntry,
            dexCount = a.dexCount + b.dexCount,
            entryCount = a.entryCount + b.entryCount,
            // Any readable code in the set means the set was analysable.
            complete = a.complete || b.complete,
            apiCalls = a.apiCalls + b.apiCalls,
            // The base APK's manifest and certificate are the app's. A split's
            // manifest is a stub that declares little beyond its own name.
            certificate = a.certificate,
            components = a.components,
            // Compared, not discarded. Only a fingerprint we actually read can
            // disagree -- an unreadable signature block is unknown, and calling
            // unknown a mismatch would accuse every APK we failed to parse.
            splitSignerMismatch = a.splitSignerMismatch || (
                a.certificate.complete && b.certificate.complete &&
                    a.certificate.fingerprintSha256 != b.certificate.fingerprintSha256
                ),
            // Recomputed over the union rather than merged: an indicator can be
            // split across APKs, and deduplication has to see the whole set.
            ioc = IocExtractor.extract(strings),
            native = a.native + b.native,
            evasion = a.evasion + b.evasion,
            // A flow found in any APK of the set belongs to the set: a split can
            // hold the source and the base the sink, or the reverse.
            taint = a.taint + b.taint
        )
    }

    private fun collect(zip: ZipFile): DeepEvidence {
        // Decided from entry names before anything is inflated, so the layout is
        // known in time to look for code in the right place.
        val format = ApkLayout.detect(zip.entries().toList().map { it.name })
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
        var splitName: String? = null
        var taint = TaintEvidence.NONE
        var taintDexParsed = 0
        val archive = mutableListOf<ArchiveEntryFacts>()

        val entries = zip.entries()
        while (entries.hasMoreElements() && entryCount < MAX_ENTRIES) {
            val entry = entries.nextElement()
            entryCount++
            if (entry.isDirectory) continue
            // A bundle's paths are rewritten to the plain-APK shape, so every
            // check below works on a format it was never written for. Null means
            // build metadata rather than app content -- skipped, since reporting
            // bundletool's own records as app findings would be nonsense.
            val name = ApkLayout.normalise(entry.name, format) ?: continue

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
                    // Data-flow analysis is the heaviest read -- it decodes every
                    // method's bytecode -- so it is capped separately from the
                    // reference-table read above. Multidex past this bound is
                    // rare, and a payload hidden that deep also trips the
                    // hidden-dex and packer checks.
                    if (taintDexParsed < MAX_TAINT_DEX) {
                        val t = TaintAnalyzer.analyze(bytes)
                        if (t.complete) { taint += t; taintDexParsed++ }
                    }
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
                        ?.let { bytes ->
                            components = ComponentAnalyzer.analyze(bytes)
                            // Read from the manifest, not the filename: the
                            // installer honours this attribute, and a file on
                            // disk can be named anything at all.
                            splitName = ApkLayout.splitName(AxmlParser.parse(bytes))
                        }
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
            evasion = EvasionAnalyzer.analyze(archive, strings),
            taint = taint,
            format = if (format == ApkFormat.APK && splitName != null) ApkFormat.SPLIT else format,
            splitName = splitName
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
