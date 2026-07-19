package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers ELF parsing of bundled native libraries.
 *
 * Builds real ELF byte streams — correct headers, section table, symbol table
 * and string table — rather than mocking, because the failure modes that matter
 * are all layout arithmetic: a wrong offset yields an empty symbol list
 * silently, which reads exactly like a clean library.
 */
class ElfAnalyzerTest {

    /**
     * A minimal but structurally valid shared object.
     *
     * Layout: header, then .dynstr, then .dynsym, then the section header table.
     */
    private fun buildElf(
        imports: List<String>,
        exports: List<String> = emptyList(),
        is64: Boolean = true,
        little: Boolean = true,
        machine: Int = 0xB7   // arm64
    ): ByteArray {
        val symEntSize = if (is64) 24 else 16
        val shEntSize = if (is64) 64 else 40
        val headerSize = if (is64) 64 else 52

        // .dynstr: a leading NUL, then each name NUL-terminated.
        val strBytes = ArrayList<Byte>().apply { add(0) }
        val nameOffsets = LinkedHashMap<String, Int>()
        (imports + exports).forEach { n ->
            nameOffsets[n] = strBytes.size
            strBytes.addAll(n.toByteArray(Charsets.UTF_8).toList())
            strBytes.add(0)
        }

        val strOff = headerSize
        val symOff = strOff + strBytes.size
        val symCount = imports.size + exports.size + 1 // index 0 is reserved
        val shOff = symOff + symCount * symEntSize
        val total = shOff + 3 * shEntSize

        val out = ByteArray(total)

        // ---- ELF header ----
        out[0] = 0x7F; out[1] = 'E'.code.toByte(); out[2] = 'L'.code.toByte(); out[3] = 'F'.code.toByte()
        out[4] = if (is64) 2 else 1
        out[5] = if (little) 1 else 2
        out[6] = 1
        w2(out, 0x10, 3, little)          // e_type = ET_DYN
        w2(out, 0x12, machine, little)
        if (is64) {
            w8(out, 0x28, shOff.toLong(), little)
            w2(out, 0x3A, shEntSize, little)
            w2(out, 0x3C, 3, little)      // 3 sections
        } else {
            w4(out, 0x20, shOff, little)
            w2(out, 0x2E, shEntSize, little)
            w2(out, 0x30, 3, little)
        }

        strBytes.forEachIndexed { i, b -> out[strOff + i] = b }

        // ---- symbols ----
        (imports + exports).forEachIndexed { i, name ->
            val s = symOff + (i + 1) * symEntSize
            val isImport = i < imports.size
            val shndx = if (isImport) 0 else 1
            w4(out, s, nameOffsets[name]!!, little)          // st_name
            if (is64) {
                out[s + 4] = 0x12                             // info: GLOBAL FUNC
                w2(out, s + 6, shndx, little)                 // st_shndx
            } else {
                out[s + 12] = 0x12
                w2(out, s + 14, shndx, little)
            }
        }

        // ---- section headers: null, .dynstr, .dynsym ----
        fun section(index: Int, type: Int, offset: Int, size: Int, link: Int, entSize: Int) {
            val s = shOff + index * shEntSize
            w4(out, s + 4, type, little)
            if (is64) {
                w8(out, s + 0x18, offset.toLong(), little)
                w8(out, s + 0x20, size.toLong(), little)
                w4(out, s + 0x28, link, little)
                w8(out, s + 0x38, entSize.toLong(), little)
            } else {
                w4(out, s + 0x10, offset, little)
                w4(out, s + 0x14, size, little)
                w4(out, s + 0x18, link, little)
                w4(out, s + 0x24, entSize, little)
            }
        }
        section(0, 0, 0, 0, 0, 0)                                       // SHT_NULL
        section(1, 3, strOff, strBytes.size, 0, 0)                      // SHT_STRTAB
        section(2, 11, symOff, symCount * symEntSize, 1, symEntSize)    // SHT_DYNSYM -> link .dynstr

        return out
    }

    private fun w2(b: ByteArray, o: Int, v: Int, little: Boolean) {
        if (little) { b[o] = (v and 0xFF).toByte(); b[o + 1] = ((v shr 8) and 0xFF).toByte() }
        else { b[o] = ((v shr 8) and 0xFF).toByte(); b[o + 1] = (v and 0xFF).toByte() }
    }

    private fun w4(b: ByteArray, o: Int, v: Int, little: Boolean) {
        for (i in 0..3) {
            val shift = if (little) i * 8 else (3 - i) * 8
            b[o + i] = ((v shr shift) and 0xFF).toByte()
        }
    }

    private fun w8(b: ByteArray, o: Int, v: Long, little: Boolean) {
        for (i in 0..7) {
            val shift = if (little) i * 8 else (7 - i) * 8
            b[o + i] = ((v shr shift) and 0xFF).toByte()
        }
    }

    // ---- recognition -------------------------------------------------------

    @Test
    fun `recognises an elf`() {
        assertTrue(ElfAnalyzer.isElf(buildElf(listOf("printf"))))
        assertFalse(ElfAnalyzer.isElf("not an elf at all, just text here".toByteArray()))
        assertFalse(ElfAnalyzer.isElf(ByteArray(100)))
    }

    // ---- symbol recovery ---------------------------------------------------

    @Test
    fun `recovers imported symbols`() {
        val elf = buildElf(listOf("execve", "dlopen", "socket"))

        val e = ElfAnalyzer.analyze(elf)

        assertTrue(e.complete)
        assertTrue(e.imports("execve"))
        assertTrue(e.imports("dlopen"))
        assertTrue(e.imports("socket"))
        assertFalse(e.imports("ptrace"))
    }

    @Test
    fun `separates imports from exports`() {
        // st_shndx == 0 means undefined, i.e. supplied by something else. That
        // distinction is what makes the import list meaningful.
        val elf = buildElf(imports = listOf("malloc"), exports = listOf("Java_com_evil_Native_run"))

        val e = ElfAnalyzer.analyze(elf)

        assertTrue(e.importedSymbols.contains("malloc"))
        assertTrue(e.exportedSymbols.contains("Java_com_evil_Native_run"))
        assertFalse(e.importedSymbols.contains("Java_com_evil_Native_run"))
    }

    @Test
    fun `reads the architecture`() {
        assertEquals("arm64", ElfAnalyzer.analyze(buildElf(listOf("x"), machine = 0xB7)).architecture)
        assertEquals("arm", ElfAnalyzer.analyze(buildElf(listOf("x"), machine = 0x28)).architecture)
        assertEquals("x86_64", ElfAnalyzer.analyze(buildElf(listOf("x"), machine = 0x3E)).architecture)
    }

    // ---- the format variants an APK actually ships -------------------------

    @Test
    fun `parses 32-bit libraries`() {
        // An APK carries one library per ABI, and 32-bit entries use a different
        // symbol layout -- st_shndx moves from byte 6 to byte 14.
        val e = ElfAnalyzer.analyze(buildElf(listOf("execve", "dlsym"), is64 = false, machine = 0x28))

        assertTrue(e.complete)
        assertTrue(e.imports("execve"))
        assertTrue(e.imports("dlsym"))
    }

    @Test
    fun `parses big-endian libraries`() {
        val e = ElfAnalyzer.analyze(buildElf(listOf("ptrace"), little = false))

        assertTrue(e.complete)
        assertTrue(e.imports("ptrace"))
    }

    @Test
    fun `matching is case-insensitive`() {
        val e = ElfAnalyzer.analyze(buildElf(listOf("DlOpen")))

        assertTrue(e.imports("dlopen"))
    }

    // ---- merging across ABIs ----------------------------------------------

    @Test
    fun `evidence from several libraries merges`() {
        val a = ElfAnalyzer.analyze(buildElf(listOf("socket")))
        val b = ElfAnalyzer.analyze(buildElf(listOf("dlopen")))

        val merged = a + b

        assertTrue(merged.imports("socket"))
        assertTrue(merged.imports("dlopen"))
        assertEquals(2, merged.librariesAnalysed)
        assertTrue(merged.complete)
    }

    // ---- robustness --------------------------------------------------------

    @Test
    fun `a truncated library fails closed`() {
        val elf = buildElf(listOf("execve"))

        assertFalse(ElfAnalyzer.analyze(elf.copyOf(70)).complete)
        assertFalse(ElfAnalyzer.analyze(ByteArray(0)).complete)
    }

    @Test
    fun `a crafted section count is refused`() {
        // Hostile input: a claimed 60,000 sections must not be allocated for.
        val elf = buildElf(listOf("execve"))
        w2(elf, 0x3C, 60_000, true)

        assertFalse(ElfAnalyzer.analyze(elf).complete)
    }

    @Test
    fun `an out-of-range section table offset is refused`() {
        val elf = buildElf(listOf("execve"))
        w8(elf, 0x28, 9_999_999L, true)

        assertFalse(ElfAnalyzer.analyze(elf).complete)
    }

    // ---- rule integration --------------------------------------------------

    @Test
    fun `native rules fire from parsed symbols`() {
        val native = ElfAnalyzer.analyze(buildElf(listOf("execve", "dlopen", "socket")))
        val evidence = ScanEvidence(native = native, deepComplete = true)

        val rules = listOf(
            Rule(id = "EXEC", name = "n", category = "trojan", severity = "high", score = 35,
                description = "d", nativeImportsAny = listOf("execve", "system")),
            Rule(id = "LOAD", name = "n", category = "trojan", severity = "high", score = 30,
                description = "d", nativeImportsAny = listOf("dlopen")),
            Rule(id = "NET", name = "n", category = "spyware", severity = "medium", score = 25,
                description = "d", nativeImportsAny = listOf("socket"))
        )

        assertEquals(3, RuleEngine.evaluate(evidence, rules).size)
    }

    @Test
    fun `an unparsed library satisfies no native condition`() {
        // NativeEvidence.NONE has an empty import set, so a naive check reads an
        // unreadable library as one that imports nothing dangerous. A library we
        // could not parse is opaque, not safe.
        val evidence = ScanEvidence(native = NativeEvidence.NONE, deepComplete = true)
        val rule = Rule(
            id = "EXEC", name = "n", category = "c", severity = "high", score = 35,
            description = "d", nativeImportsAny = listOf("execve")
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    @Test
    fun `native_imports_all requires every symbol`() {
        val evidence = ScanEvidence(
            native = ElfAnalyzer.analyze(buildElf(listOf("dlopen"))), deepComplete = true
        )
        val rule = Rule(
            id = "COMBO", name = "n", category = "c", severity = "high", score = 40,
            description = "d", nativeImportsAll = listOf("dlopen", "mmap")
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    @Test
    fun `a fired native rule names the symbol`() {
        val evidence = ScanEvidence(
            native = ElfAnalyzer.analyze(buildElf(listOf("execve"))), deepComplete = true
        )
        val rule = Rule(
            id = "EXEC", name = "n", category = "c", severity = "high", score = 35,
            description = "d", nativeImportsAny = listOf("execve")
        )

        val hit = RuleEngine.evaluate(evidence, listOf(rule)).single()

        assertTrue(hit.matchedStrings.any { it.contains("execve") })
    }
}
