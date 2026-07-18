package com.sentinel.antivirus.data

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.sentinel.antivirus.data.deep.ApkInspector
import com.sentinel.antivirus.data.deep.RuleDb
import com.sentinel.antivirus.data.deep.RuleEngine
import com.sentinel.antivirus.data.deep.ScanEvidence
import com.sentinel.antivirus.data.deep.ScanVerdict
import com.sentinel.antivirus.data.deep.VerdictEngine
import java.io.File

/**
 * Full assessment of a freshly installed package — the real-time monitor's
 * answer to "is this app malicious?".
 *
 * A signature hit ends it. Otherwise the installed APK's code is inspected and
 * fused with real device evidence the picked-file scan can't see: who installed
 * it, and whether it exposes unprotected exported components. Blocking I/O
 * (hashing already done by the caller, plus DEX parsing) — call off the main
 * thread.
 */
object InstallScanner {

    /**
     * Decide a verdict for an installed package whose APK is at [sourceDir] and
     * whose hash produced [signature] (null if no signature matched).
     */
    fun assess(ctx: Context, pkg: String, sourceDir: String, signature: SigMatch?): ScanVerdict {
        // A known hash is a fact; nothing else needs to run.
        if (signature != null) {
            return VerdictEngine.decide(signature, emptyList(), scanCompleted = true, deepCompleted = false)
        }

        val pm = ctx.packageManager
        val info: PackageInfo? = runCatching { packageInfo(pm, pkg) }.getOrNull()

        RuleDb.load(ctx)
        val deep = ApkInspector.inspect(File(sourceDir))

        val evidence = ScanEvidence(
            permissions = AppCatalog.friendlyPermissions(info?.requestedPermissions).toSet(),
            strings = deep.strings,
            nativeLibCount = deep.nativeLibs.size,
            maxEntropy = deep.maxEntropy,
            installerUnknown = installerUnknown(pm, pkg),
            hasUnprotectedExported = info?.services?.any { it.exported && it.permission == null } == true,
            deepComplete = deep.complete
        )
        val hits = RuleEngine.evaluate(evidence, RuleDb.rules)
        return VerdictEngine.decide(signature, hits, scanCompleted = true, deepCompleted = deep.complete)
    }

    private fun packageInfo(pm: PackageManager, pkg: String): PackageInfo {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
        return if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, flags)
        }
    }

    /** A just-installed app with no recorded installer was sideloaded. */
    private fun installerUnknown(pm: PackageManager, pkg: String): Boolean {
        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
            else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        }.getOrNull()
        return installer == null
    }
}
