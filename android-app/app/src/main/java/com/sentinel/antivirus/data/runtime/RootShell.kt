package com.sentinel.antivirus.data.runtime

import java.io.ByteArrayOutputStream

/**
 * A privileged command channel.
 *
 * Abstracted behind an interface so the parts built on top of it — process
 * lookup, memory reading, the whole runtime scan — can be exercised in unit
 * tests with a scripted shell, while the real thing shells out to `su` on a
 * rooted device. Nothing above this layer knows or cares which it is talking to.
 */
interface Shell {
    /** True when privileged commands actually run as root. */
    val rooted: Boolean

    /** Run [command], returning its stdout as text, or null on failure. */
    fun exec(command: String): String?

    /** Run [command], returning its stdout as raw bytes — for reading memory. */
    fun execBytes(command: String): ByteArray?
}

/**
 * Runs commands as root through `su`, the way a rooted device or emulator allows.
 *
 * This is the one component that genuinely needs a rooted device and so cannot
 * be unit-tested here — every decision built on it can, because they take a
 * [Shell]. On a device without root, [rooted] is false and every call returns
 * null, so the runtime scanner degrades to "not available" rather than failing:
 * memory analysis is an enhancement over static scanning, never a prerequisite.
 *
 * Verified on an Android Studio emulator (`adb root`); see the runtime-scan
 * verification notes.
 */
object RootShell : Shell {

    override val rooted: Boolean by lazy { probeRoot() }

    /** `su -c id` returns uid=0 exactly when we truly have root. */
    private fun probeRoot(): Boolean {
        val id = runCatching { rawExec(arrayOf("su", "-c", "id")) }.getOrNull() ?: return false
        return id.contains("uid=0")
    }

    override fun exec(command: String): String? {
        if (!rooted) return null
        return runCatching { rawExec(arrayOf("su", "-c", command)) }.getOrNull()
    }

    override fun execBytes(command: String): ByteArray? {
        if (!rooted) return null
        return runCatching { rawExecBytes(arrayOf("su", "-c", command)) }.getOrNull()
    }

    private fun rawExec(argv: Array<String>): String =
        rawExecBytes(argv).toString(Charsets.UTF_8)

    private fun rawExecBytes(argv: Array<String>): ByteArray {
        val process = ProcessBuilder(*argv).redirectErrorStream(false).start()
        val out = ByteArrayOutputStream()
        process.inputStream.use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
        }
        process.waitFor()
        return out.toByteArray()
    }
}
