package com.sentinel.antivirus.data.runtime

/**
 * What files an app currently holds open, and which of them are not its to read.
 *
 * [observed] is the honest gate: false means the descriptor table could not be
 * read, and the lists mean nothing — never "the app opened nothing". When true,
 * [suspicious] are the open files that belong to another app or a protected
 * system store.
 */
data class FileAccessActivity(
    val observed: Boolean = false,
    val openFileCount: Int = 0,
    val suspicious: List<AccessedFile> = emptyList()
) {
    /** The app has another app's private data open. The core spyware signal. */
    val readsOtherAppData: Boolean
        get() = suspicious.any { it.reason.contains("another app") }

    val hasSuspiciousAccess: Boolean get() = suspicious.isNotEmpty()

    companion object {
        val NONE = FileAccessActivity()
    }
}

/**
 * Watches the files an app has open for cross-app data theft.
 *
 * The fourth and last runtime monitor. Like the others it only observes — it
 * reads `/proc/<pid>/fd`, it does not touch the files — so it cannot corrupt or
 * lock anything, and it needs root to see another process's descriptors. All the
 * classification runs off a [Shell], so it is tested without a device; only the
 * `su` channel needs the emulator.
 *
 * Off a rooted device it returns [FileAccessActivity.NONE].
 */
object FileAccessMonitor {

    /** Emits `fd|target` for every open descriptor of a pid. */
    private fun listCommand(pid: Int): String =
        "for f in /proc/$pid/fd/*; do echo \"\$f|\$(readlink \$f 2>/dev/null)\"; done"

    /** The process name (its package), NULs turned to spaces by the shell. */
    private fun nameCommand(pid: Int): String = "cat /proc/$pid/cmdline | tr '\\0' ' '"

    private const val MAX_REPORTED = 20

    fun monitorPackage(pkg: String, shell: Shell = RootShell): FileAccessActivity {
        if (!shell.rooted) return FileAccessActivity.NONE
        val pid = RuntimeScanner.pidOf(pkg, shell) ?: return FileAccessActivity.NONE
        return monitor(pid, pkg, shell)
    }

    fun monitorPid(pid: Int, shell: Shell = RootShell): FileAccessActivity {
        if (!shell.rooted) return FileAccessActivity.NONE
        // The process name is the package. The command replaces cmdline's NUL
        // separators with spaces, so the first token is the name; the ":private"
        // process suffix is dropped so an app's own data is not read as another's.
        val own = shell.exec(nameCommand(pid))
            ?.trim()?.substringBefore(' ')?.substringBefore(':')?.trim().orEmpty()
        return monitor(pid, own, shell)
    }

    private fun monitor(pid: Int, ownPackage: String, shell: Shell): FileAccessActivity {
        val listing = shell.exec(listCommand(pid)) ?: return FileAccessActivity.NONE
        val paths = ProcFd.parse(listing)
        if (paths.isEmpty()) return FileAccessActivity.NONE

        val suspicious = paths.mapNotNull { path ->
            ProcFd.suspicionOf(path, ownPackage)?.let { AccessedFile(path, it) }
        }.distinct().take(MAX_REPORTED)

        return FileAccessActivity(
            observed = true,
            openFileCount = paths.size,
            suspicious = suspicious
        )
    }
}
