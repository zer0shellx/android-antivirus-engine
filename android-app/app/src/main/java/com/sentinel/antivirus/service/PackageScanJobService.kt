package com.sentinel.antivirus.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.PersistableBundle
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.AppCatalog
import com.sentinel.antivirus.data.ProtectionEvent
import com.sentinel.antivirus.data.ProtectionLog
import com.sentinel.antivirus.data.ScanResultProcessor
import com.sentinel.antivirus.data.ScanTrigger
import com.sentinel.antivirus.data.deep.ScanOrchestrator
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future

/** Durable post-install deep analysis, kept outside the short broadcast window. */
class PackageScanJobService : JobService() {
    private val executor = Executors.newSingleThreadExecutor()
    private val running = ConcurrentHashMap<Int, Future<*>>()

    override fun onStartJob(params: JobParameters): Boolean {
        val pkg = params.extras.getString(KEY_PACKAGE)
        val trigger = runCatching {
            ScanTrigger.valueOf(params.extras.getString(KEY_TRIGGER) ?: "")
        }.getOrNull()
        if (pkg.isNullOrBlank() || trigger == null) return false

        val future = executor.submit {
            try {
                Prefs.init(applicationContext)
                ProtectionLog.init(applicationContext)
                val app = AppCatalog.refreshPackage(applicationContext, pkg)
                if (app == null) {
                    ProtectionLog.record(
                        ProtectionEvent(
                            title = "Scan failed: $pkg",
                            detail = "The package disappeared before analysis could start",
                            danger = true,
                            at = System.currentTimeMillis()
                        ),
                        threat = false
                    )
                } else {
                    // A package event concerns one new artifact, so spend the
                    // extra seconds and inspect its DEX instead of stopping at
                    // the adaptive full-device threshold.
                    val outcome = ScanOrchestrator.scan(
                        applicationContext,
                        app,
                        forceDeep = true,
                        // One freshly installed or updated app is exactly the
                        // targeted case a cloud lookup is for -- and the case
                        // where catching known malware the local DB missed
                        // matters most.
                        checkReputation = true
                    )
                    ScanResultProcessor.process(
                        applicationContext,
                        app,
                        outcome,
                        trigger,
                        notifyUser = true
                    )
                }
            } finally {
                running.remove(params.jobId)
                jobFinished(params, false)
            }
        }
        running[params.jobId] = future
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        running.remove(params.jobId)?.cancel(true)
        // The package still needs a verdict; ask JobScheduler to retry.
        return true
    }

    override fun onDestroy() {
        running.values.forEach { it.cancel(true) }
        running.clear()
        executor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val KEY_PACKAGE = "package"
        private const val KEY_TRIGGER = "trigger"
        fun schedule(ctx: Context, packageName: String, trigger: ScanTrigger): Boolean {
            val extras = PersistableBundle().apply {
                putString(KEY_PACKAGE, packageName)
                putString(KEY_TRIGGER, trigger.name)
            }
            // Reserve the high namespace bit for package scans and retain 30
            // hash bits. A small modulo range makes collisions likely on a
            // device with hundreds of apps and can replace the wrong job.
            val jobId = 0x40000000 or (packageName.hashCode() and 0x3FFFFFFF)
            val info = JobInfo.Builder(
                jobId,
                ComponentName(ctx, PackageScanJobService::class.java)
            )
                .setExtras(extras)
                .setMinimumLatency(0L)
                .setOverrideDeadline(10_000L)
                .build()

            return ctx.getSystemService(JobScheduler::class.java).schedule(info) ==
                JobScheduler.RESULT_SUCCESS
        }
    }
}
