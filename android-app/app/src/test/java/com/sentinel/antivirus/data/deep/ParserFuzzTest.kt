package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Random
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Feeds every parser deliberately broken input and requires it to survive.
 *
 * These parsers read files chosen by an attacker. A malformed DEX that throws
 * out of the scan loop, or an ELF header whose section count sends the reader
 * into a long walk, is a denial of service on the scanner itself — and the app
 * that stops scanning is the one the user still believes is protecting them.
 *
 * The contract each parser is held to here is narrow and absolute:
 *
 *  1. Never throw. Callers treat a parse failure as "we learned nothing", which
 *     only works if failure arrives as a value rather than an exception.
 *  2. Never hang. Every call is run on its own thread with a deadline, so a
 *     parser that loops forever fails as a test rather than wedging the build.
 *  3. Never claim completeness on garbage. A result marked complete is one the
 *     rule engine will draw conclusions from.
 *
 * Seeds are fixed so a failure reproduces exactly. The seed is printed with any
 * failure, and the offending bytes are dumped, because a fuzz failure nobody can
 * reproduce is a rumour rather than a bug report.
 */
class ParserFuzzTest {

    /** Iterations per parser. Enough to explore, fast enough to run every build. */
    private val ITERATIONS = 400

    /** No parser should need anywhere near this on inputs of a few KB. */
    private val DEADLINE_MS = 3_000L

    // ---- harness -----------------------------------------------------------

    /**
     * Runs [body] on its own thread and fails the test if it throws or stalls.
     *
     * The thread is a deliberate cost: an assertion after the fact cannot tell
     * a slow parser from one that never returns, and the second is the failure
     * that matters.
     */
    private fun guarded(label: String, seed: Long, input: ByteArray, body: () -> Unit) {
        var thrown: Throwable? = null
        val worker = Thread {
            try {
                body()
            } catch (t: Throwable) {
                thrown = t
            }
        }
        worker.isDaemon = true
        worker.start()
        worker.join(DEADLINE_MS)

        if (worker.isAlive) {
            fail("$label did not return within ${DEADLINE_MS}ms (seed=$seed)\n${dump(input)}")
        }
        thrown?.let {
            fail("$label threw ${it::class.java.name}: ${it.message} (seed=$seed)\n${dump(input)}")
        }
    }

    /** First bytes of the offending input, so a failure can be reproduced. */
    private fun dump(input: ByteArray): String =
        "input[${input.size}] = " +
            input.take(64).joinToString(" ") { "%02x".format(it) } +
            if (input.size > 64) " ..." else ""

    // ---- mutators ----------------------------------------------------------

    /**
     * Breaks [original] in one of several ways.
     *
     * The length- and offset-field corruptions are the important ones. Random
     * bit flips mostly produce input that fails the magic check on the first
     * line; a plausible header carrying an absurd count is what actually walks a
     * parser off the end of its buffer.
     */
    private fun mutate(original: ByteArray, rng: Random): ByteArray {
        val b = original.copyOf()
        if (b.isEmpty()) return b

        return when (rng.nextInt(8)) {
            // Flip scattered bits.
            0 -> b.also {
                repeat(1 + rng.nextInt(8)) {
                    val i = rng.nextInt(b.size)
                    b[i] = (b[i].toInt() xor (1 shl rng.nextInt(8))).toByte()
                }
            }
            // Cut it short: every parser must handle a truncated file.
            1 -> b.copyOf(rng.nextInt(b.size))
            // Keep the header, destroy the body.
            2 -> b.also {
                for (i in minOf(16, b.size) until b.size) b[i] = rng.nextInt(256).toByte()
            }
            // A huge count or offset where a small one belongs. This is the
            // mutation that finds unchecked arithmetic.
            3 -> b.also { writeU4(b, aligned(rng, b.size), 0x7FFF_FFFF) }
            // A negative value read as unsigned, or as a signed index.
            4 -> b.also { writeU4(b, aligned(rng, b.size), -1) }
            // An offset pointing back at the header: the shape of a cycle.
            5 -> b.also { writeU4(b, aligned(rng, b.size), 0) }
            // Zero a run, which tends to produce empty tables and null names.
            6 -> b.also {
                val start = rng.nextInt(b.size)
                val end = minOf(b.size, start + rng.nextInt(64))
                for (i in start until end) b[i] = 0
            }
            // Append junk: trailing data must not be mistaken for structure.
            else -> b + ByteArray(rng.nextInt(128)) { rng.nextInt(256).toByte() }
        }
    }

    private fun aligned(rng: Random, size: Int): Int =
        if (size < 8) 0 else (rng.nextInt(size - 4) / 4) * 4

    private fun writeU4(buf: ByteArray, off: Int, value: Int) {
        if (off + 4 > buf.size) return
        buf[off] = (value and 0xFF).toByte()
        buf[off + 1] = ((value shr 8) and 0xFF).toByte()
        buf[off + 2] = ((value shr 16) and 0xFF).toByte()
        buf[off + 3] = ((value shr 24) and 0xFF).toByte()
    }

    // ---- seed inputs -------------------------------------------------------

    private fun validDex(): ByteArray {
        val strings = listOf("Lcom/example/Foo;", "http://example.com", "exec", "onCreate")
        val idTableOff = 112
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
        byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00).copyInto(out)
        writeU4(out, 56, strings.size)
        writeU4(out, 60, idTableOff)
        offsets.forEachIndexed { i, off -> writeU4(out, idTableOff + i * 4, off) }
        data.forEachIndexed { i, byte -> out[dataOff + i] = byte }
        return out
    }

    private fun validAxml(): ByteArray {
        val b = AxmlBuilder()
        b.start("manifest", mapOf("package" to "com.example.app"))
        b.start("application", mapOf("debuggable" to "false"))
        b.start("activity", mapOf("name" to ".Main", "exported" to "true"))
        b.end("activity")
        b.end("application")
        b.end("manifest")
        return b.build()
    }

    /** A 64-bit little-endian ELF header with one section header entry. */
    private fun validElf(): ByteArray {
        val out = ByteArray(512)
        byteArrayOf(0x7F, 0x45, 0x4C, 0x46).copyInto(out)
        out[4] = 2 // 64-bit
        out[5] = 1 // little endian
        out[6] = 1 // version
        out[16] = 3 // ET_DYN
        writeU4(out, 24 + 0, 0)
        // e_shoff at 0x28 (64-bit), section headers at 256
        writeU4(out, 0x28, 256)
        out[0x3A] = 64 // e_shentsize
        out[0x3C] = 2  // e_shnum
        out[0x3E] = 1  // e_shstrndx
        return out
    }

    private fun validZip(): ByteArray {
        val bos = ByteArrayOutputStream()
        ZipOutputStream(bos).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml")); zip.write(validAxml()); zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex")); zip.write(validDex()); zip.closeEntry()
            zip.putNextEntry(ZipEntry("lib/arm64-v8a/libx.so")); zip.write(validElf()); zip.closeEntry()
        }
        return bos.toByteArray()
    }

    // ---- the parsers -------------------------------------------------------

    @Test
    fun `dex string extraction survives corrupt input`() {
        val seed = validDex()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("DexStrings.extract", i.toLong(), input) {
                DexStrings.extract(input)
            }
        }
    }

    @Test
    fun `dex structural analysis survives corrupt input`() {
        val seed = validDex()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("DexAnalyzer.analyze", i.toLong(), input) {
                DexAnalyzer.analyze(input)
            }
        }
    }

    @Test
    fun `bytecode walking survives corrupt input`() {
        // DexCode decodes every method's instruction stream, following offsets
        // and lengths an attacker controls. A width read wrong, a code_off past
        // the buffer, an insns_size of 0x7fffffff -- each must end the walk, not
        // the scan.
        val seed = validDex()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("DexCode.methods", i.toLong(), input) {
                DexCode.methods(input)
            }
            guarded("TaintAnalyzer.analyze", i.toLong(), input) {
                TaintAnalyzer.analyze(input)
            }
        }
    }

    @Test
    fun `binary xml parsing survives corrupt input`() {
        val seed = validAxml()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("AxmlParser.parse", i.toLong(), input) {
                AxmlParser.parse(input)
            }
        }
    }

    @Test
    fun `component analysis survives corrupt input`() {
        val seed = validAxml()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("ComponentAnalyzer.analyze", i.toLong(), input) {
                ComponentAnalyzer.analyze(input)
            }
        }
    }

    @Test
    fun `elf parsing survives corrupt input`() {
        val seed = validElf()
        for (i in 0 until ITERATIONS) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            guarded("ElfAnalyzer.analyze", i.toLong(), input) {
                ElfAnalyzer.analyze(input)
            }
        }
    }

    @Test
    fun `whole-apk inspection survives corrupt archives`() {
        val seed = validZip()
        // Fewer iterations: each one writes a file and walks a whole archive.
        for (i in 0 until 120) {
            val rng = Random(i.toLong())
            val input = mutate(seed, rng)
            val file = File.createTempFile("fuzz", ".apk")
            file.deleteOnExit()
            file.writeBytes(input)
            guarded("ApkInspector.inspect", i.toLong(), input) {
                ApkInspector.inspect(file)
            }
            file.delete()
        }
    }

    // ---- degenerate inputs no mutator would reach --------------------------

    @Test
    fun `empty and tiny inputs are handled`() {
        val inputs = listOf(
            ByteArray(0),
            ByteArray(1),
            ByteArray(3),
            ByteArray(8),
            byteArrayOf(0x64, 0x65, 0x78, 0x0A), // dex magic and nothing else
            byteArrayOf(0x7F, 0x45, 0x4C, 0x46), // elf magic and nothing else
            byteArrayOf(0x03, 0x00, 0x08, 0x00)  // axml magic and nothing else
        )

        for ((i, input) in inputs.withIndex()) {
            guarded("DexStrings.extract", i.toLong(), input) { DexStrings.extract(input) }
            guarded("DexAnalyzer.analyze", i.toLong(), input) { DexAnalyzer.analyze(input) }
            guarded("DexCode.methods", i.toLong(), input) { DexCode.methods(input) }
            guarded("TaintAnalyzer.analyze", i.toLong(), input) { TaintAnalyzer.analyze(input) }
            guarded("AxmlParser.parse", i.toLong(), input) { AxmlParser.parse(input) }
            guarded("ComponentAnalyzer.analyze", i.toLong(), input) { ComponentAnalyzer.analyze(input) }
            guarded("ElfAnalyzer.analyze", i.toLong(), input) { ElfAnalyzer.analyze(input) }
        }
    }

    @Test
    fun `an all-zero buffer is handled`() {
        // Every length, offset and count reads as zero at once — the degenerate
        // case for anything that loops until a counter is exhausted.
        val zeros = ByteArray(4096)

        guarded("DexStrings.extract", -1, zeros) { DexStrings.extract(zeros) }
        guarded("DexAnalyzer.analyze", -1, zeros) { DexAnalyzer.analyze(zeros) }
        guarded("DexCode.methods", -1, zeros) { DexCode.methods(zeros) }
        guarded("AxmlParser.parse", -1, zeros) { AxmlParser.parse(zeros) }
        guarded("ElfAnalyzer.analyze", -1, zeros) { ElfAnalyzer.analyze(zeros) }
    }

    @Test
    fun `an all-ones buffer is handled`() {
        // The mirror case: every count reads as the largest possible value, so
        // anything that trusts a declared length allocates or walks forever.
        val ones = ByteArray(4096) { 0xFF.toByte() }

        guarded("DexStrings.extract", -2, ones) { DexStrings.extract(ones) }
        guarded("DexAnalyzer.analyze", -2, ones) { DexAnalyzer.analyze(ones) }
        guarded("DexCode.methods", -2, ones) { DexCode.methods(ones) }
        guarded("AxmlParser.parse", -2, ones) { AxmlParser.parse(ones) }
        guarded("ElfAnalyzer.analyze", -2, ones) { ElfAnalyzer.analyze(ones) }
    }

    // ---- garbage must never be reported as a finding ------------------------

    @Test
    fun `corrupt input never yields a confident result`() {
        // Surviving is not enough. A parser that returns complete=true on
        // nonsense feeds invented evidence to the rule engine, which is worse
        // than crashing: it accuses an app on the strength of noise.
        val rng = Random(99)
        var confidentOnGarbage = 0

        repeat(300) {
            val junk = ByteArray(2048) { rng.nextInt(256).toByte() }
            if (DexAnalyzer.analyze(junk).complete) confidentOnGarbage++
            if (ElfAnalyzer.analyze(junk).complete) confidentOnGarbage++
            if (ComponentAnalyzer.analyze(junk).complete) confidentOnGarbage++
        }

        assertTrue(
            "$confidentOnGarbage parses claimed completeness on random bytes",
            confidentOnGarbage == 0
        )
    }

    @Test
    fun `indicator extraction survives hostile strings`() {
        // The IOC extractor takes strings straight from a DEX, so its input is
        // attacker-chosen too — including the pathological shapes that make a
        // careless regex backtrack forever.
        val rng = Random(7)
        val hostile = buildList {
            add("http://" + "a".repeat(20_000))
            add(".".repeat(5_000))
            add("a" + ".a".repeat(3_000))
            add("http://" + "a.".repeat(3_000) + "com")
            add("   ")
            add("....com")
            add(":".repeat(2_000))
            add("1." + "2.".repeat(2_000) + "3")
            repeat(200) { add(buildString { repeat(200) { append(rng.nextInt(128).toChar()) } }) }
        }

        guarded("IocExtractor.extract", -3, ByteArray(0)) {
            IocExtractor.extract(hostile)
        }
    }
}
