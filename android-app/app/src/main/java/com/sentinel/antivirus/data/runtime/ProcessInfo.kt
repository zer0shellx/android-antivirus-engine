package com.sentinel.antivirus.data.runtime

/** One process, reduced to what spawn analysis needs: who it is and who started it. */
data class ProcessInfo(val pid: Int, val ppid: Int, val cmdline: String) {
    /** The executable that was run, without its path or arguments. */
    val command: String
        get() = cmdline.trim().substringBefore(' ').substringAfterLast('/')
}

/** A child process an app started that it had no ordinary reason to. */
data class SpawnedProcess(val pid: Int, val cmdline: String, val reason: String)

/**
 * Parses a process listing and reasons about who spawned whom.
 *
 * A normal app runs entirely inside its own sandbox. When it instead reaches out
 * and executes a separate program — `su` to ask for root, a shell to run a
 * command string, `pm` to install another package, `mount` to remount the system
 * — that is behaviour a static permission list cannot show, because there is no
 * permission for it. It only appears at runtime, as a child process, and this is
 * how it is caught.
 *
 * Pure and separate from the reading, so the classification can be tested against
 * real process trees without a device. Input is one `pid|ppid|cmdline` record
 * per line; a malformed line is skipped.
 */
object ProcTree {

    /**
     * Programs an app has no ordinary business executing, mapped to why it matters.
     *
     * Keyed by the bare command name. These are external binaries — a normal app
     * does its work through the framework, in-process; shelling out to one of
     * these is the footprint of an app doing something the sandbox is meant to
     * stop.
     */
    private val SUSPICIOUS: Map<String, String> = mapOf(
        "su" to "requested root access (su)",
        "sh" to "spawned a shell",
        "mksh" to "spawned a shell",
        "bash" to "spawned a shell",
        "busybox" to "spawned a busybox multi-tool",
        "toybox" to "spawned a toybox multi-tool",
        "pm" to "drove the package manager (install/uninstall)",
        "mount" to "remounted the filesystem",
        "umount" to "unmounted a filesystem",
        "dd" to "raw block-device access (dd)",
        "chmod" to "changed file permissions",
        "chown" to "changed file ownership",
        "insmod" to "loaded a kernel module",
        "setenforce" to "changed SELinux enforcement"
    )

    private const val MAX_LINES = 50_000

    fun parse(text: String): List<ProcessInfo> {
        val out = ArrayList<ProcessInfo>()
        var count = 0
        for (raw in text.lineSequence()) {
            if (count++ >= MAX_LINES) break
            parseLine(raw)?.let(out::add)
        }
        return out
    }

    fun parseLine(line: String): ProcessInfo? {
        val parts = line.split('|', limit = 3)
        if (parts.size < 3) return null
        val pid = parts[0].trim().toIntOrNull() ?: return null
        val ppid = parts[1].trim().toIntOrNull() ?: return null
        return ProcessInfo(pid, ppid, parts[2].trim())
    }

    /**
     * Every descendant of [rootPid] — children, their children, and so on.
     *
     * Transitive on purpose: `su` often spawns a shell, which spawns the real
     * command, so stopping at direct children would miss the payload two hops
     * down. Guarded against cycles a malformed table could contain.
     */
    fun descendantsOf(processes: List<ProcessInfo>, rootPid: Int): List<ProcessInfo> {
        val byParent = processes.groupBy { it.ppid }
        val out = ArrayList<ProcessInfo>()
        val seen = HashSet<Int>()
        val queue = ArrayDeque<Int>()
        queue.add(rootPid)
        seen.add(rootPid)
        while (queue.isNotEmpty()) {
            val parent = queue.removeFirst()
            for (child in byParent[parent].orEmpty()) {
                if (seen.add(child.pid)) {
                    out.add(child)
                    queue.add(child.pid)
                }
            }
        }
        return out
    }

    /** The reason a spawned process is suspicious, or null if it is ordinary. */
    fun suspicionOf(process: ProcessInfo): String? = SUSPICIOUS[process.command]
}
