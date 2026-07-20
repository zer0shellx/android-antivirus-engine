package com.sentinel.antivirus.data.runtime

/**
 * What child processes an app has spawned, and which of them it should not have.
 *
 * [observed] is the honest gate: false means the process table could not be read
 * (no root, app gone), and the lists mean nothing — never "the app spawned
 * nothing". When true, [children] are the app's live descendants and [suspicious]
 * are the ones running programs a sandboxed app has no ordinary reason to.
 */
data class ProcessActivity(
    val observed: Boolean = false,
    val children: List<ProcessInfo> = emptyList(),
    val suspicious: List<SpawnedProcess> = emptyList()
) {
    /** The app asked for root at runtime. The single strongest signal here. */
    val requestedRoot: Boolean get() = suspicious.any { it.reason.contains("root") }

    /** The app shelled out to run commands. */
    val spawnedShell: Boolean get() = suspicious.any { it.reason.contains("shell") }

    val hasSuspiciousSpawn: Boolean get() = suspicious.isNotEmpty()

    companion object {
        val NONE = ProcessActivity()
    }
}

/**
 * Watches an app's child processes for runtime abuse the sandbox is meant to stop.
 *
 * Dynamic analysis of behaviour, like the memory and network monitors, and like
 * them it only observes — it reads the process table, it does not interfere with
 * scheduling or kill anything, so it cannot destabilise the device. It needs
 * root to see other apps' processes, and the same [Shell] abstraction keeps the
 * reasoning — build the tree, find descendants, classify — testable without one.
 *
 * Off a rooted device it returns [ProcessActivity.NONE].
 */
object RuntimeProcessMonitor {

    /** Emits `pid|ppid|cmdline` for every process, from /proc directly. */
    private const val LIST_COMMAND =
        "for p in /proc/[0-9]*; do " +
            "pid=\${p##*/}; " +
            "ppid=\$(sed -n 's/^PPid:[[:space:]]*//p' \$p/status 2>/dev/null); " +
            "cmd=\$(cat \$p/cmdline 2>/dev/null | tr '\\0' ' '); " +
            "echo \"\$pid|\$ppid|\$cmd\"; " +
            "done"

    private const val MAX_REPORTED = 20

    fun monitorPackage(pkg: String, shell: Shell = RootShell): ProcessActivity {
        if (!shell.rooted) return ProcessActivity.NONE
        val pid = RuntimeScanner.pidOf(pkg, shell) ?: return ProcessActivity.NONE
        return monitorPid(pid, shell)
    }

    fun monitorPid(pid: Int, shell: Shell = RootShell): ProcessActivity {
        if (!shell.rooted) return ProcessActivity.NONE
        val listing = shell.exec(LIST_COMMAND) ?: return ProcessActivity.NONE

        val processes = ProcTree.parse(listing)
        if (processes.isEmpty()) return ProcessActivity.NONE

        val descendants = ProcTree.descendantsOf(processes, pid)
        val suspicious = descendants.mapNotNull { child ->
            ProcTree.suspicionOf(child)?.let { SpawnedProcess(child.pid, child.cmdline, it) }
        }.take(MAX_REPORTED)

        return ProcessActivity(
            observed = true,
            children = descendants.take(MAX_REPORTED),
            suspicious = suspicious
        )
    }
}
