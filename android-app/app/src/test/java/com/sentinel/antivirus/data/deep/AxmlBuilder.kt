package com.sentinel.antivirus.data.deep

import java.io.ByteArrayOutputStream

/**
 * A minimal binary-XML writer, so tests exercise the real AXML format.
 *
 * Shared between the component tests and the package-format tests. It earns its
 * place: the AXML parser shipped with an attribute offset measured from the
 * wrong struct, and only a genuine byte stream caught it — a mocked manifest
 * would have passed while every real APK returned no attributes at all.
 */
internal class AxmlBuilder {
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
