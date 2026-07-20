package com.sentinel.antivirus.data.runtime

/** A file an app opened it should not have. */
data class AccessedFile(val path: String, val reason: String)

/**
 * Reads a process's open file descriptors and reasons about what they touch.
 *
 * Each entry in `/proc/<pid>/fd` is a link to whatever the process has open — a
 * file, a socket, a pipe. The one that matters for spyware is a file inside
 * *another app's* private storage. Android gives every app its own directory
 * under `/data/data/<package>/` that no other app may read; an open descriptor
 * pointing into a package that is not the app's own means it crossed that line,
 * and there is no permission that grants it — so it appears nowhere a static
 * scan would look, only here, as a live open file.
 *
 * Pure and separate from the reading, so the classification is testable against
 * real `fd` listings without a device. Input is one `fd|target` record per line.
 */
object ProcFd {

    /**
     * System stores that hold other apps' or the platform's secrets.
     *
     * An app reading its own files under `/data/data/<own>/` is ordinary; these
     * paths are not an app's to read at all.
     */
    private val SENSITIVE_SYSTEM = listOf(
        "/data/system/",       // account db, package settings, locksettings
        "/data/system_ce/",
        "/data/system_de/",
        "/data/misc/keystore",
        "/data/misc/wifi"
    )

    // /data/data/<pkg>/..., /data/user/0/<pkg>/..., /data/user_de/0/<pkg>/...
    private val APP_DATA = Regex("""^/data/(?:data|user/\d+|user_de/\d+)/([^/]+)/""")

    private const val MAX_LINES = 20_000

    /** Just the resolved target paths, from a `fd|target` listing. */
    fun parse(text: String): List<String> {
        val out = ArrayList<String>()
        var count = 0
        for (raw in text.lineSequence()) {
            if (count++ >= MAX_LINES) break
            parseLine(raw)?.let(out::add)
        }
        return out
    }

    fun parseLine(line: String): String? {
        val target = line.substringAfter('|', "").trim()
        // Only real filesystem paths; sockets and pipes read as "socket:[...]".
        return if (target.startsWith("/")) target else null
    }

    /** The package whose private directory this path lives in, or null. */
    fun appDataOwner(path: String): String? = APP_DATA.find(path)?.groupValues?.get(1)

    /**
     * Why an open file is suspicious for an app owned by [ownPackage], or null.
     *
     * The load-bearing comparison is cross-app: a file under another package's
     * data directory. An app's own data, framework files, shared libraries and
     * device nodes all reach here too and are ordinary — so the classifier stays
     * quiet on them, which is what keeps this from firing on every process.
     */
    fun suspicionOf(path: String, ownPackage: String): String? {
        val owner = appDataOwner(path)
        if (owner != null && owner != ownPackage) {
            return "reads another app's private data ($owner)"
        }
        if (SENSITIVE_SYSTEM.any { path.startsWith(it) }) {
            return "reads a protected system store"
        }
        return null
    }
}
