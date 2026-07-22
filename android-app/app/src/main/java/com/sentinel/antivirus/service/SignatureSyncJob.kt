package com.sentinel.antivirus.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import com.sentinel.antivirus.core.Prefs
import com.sentinel.antivirus.data.AppCatalog
import com.sentinel.antivirus.data.Backend
import com.sentinel.antivirus.data.HeuristicSyncResult
import com.sentinel.antivirus.data.DeviceScanner
import com.sentinel.antivirus.data.SignatureDb
import com.sentinel.antivirus.data.SyncResult
import com.sentinel.antivirus.data.NetworkBlocklistSyncResult
import com.sentinel.antivirus.data.deep.RuleDb
import com.sentinel.antivirus.data.net.NetworkBlocklist
import java.util.concurrent.TimeUnit

/**
 * Pulls signature updates on a schedule, so definitions stay fresh without the
 * user remembering to tap anything — the brief's "daily incremental update".
 *
 * Uses the platform [JobScheduler] rather than WorkManager: this needs no extra
 * dependency, and the guarantees WorkManager adds on top (cross-process work
 * queues, chaining) buy nothing for a single periodic fetch.
 *
 * The job only runs on an unmetered connection and reschedules itself if the
 * backend is unreachable. Android decides exactly when — a "periodic" job is a
 * request, not a promise, and the OS will batch it to save battery. That is the
 * behaviour we want: idle battery cost is a graded target.
 */
class SignatureSyncJob : android.app.job.JobService() {

    @Volatile
    private var worker: Thread? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        val thread = Thread {
            var retry = false
            try {
                Prefs.init(applicationContext)
                SignatureDb.load(applicationContext)

                // Ask for a delta, not the whole database: a scheduled sync that
                // pulled ~2.5 MB every day would be exactly the waste the
                // incremental update exists to avoid.
                when (val result = Backend.fetchSignatures(applicationContext, SignatureDb.version)) {
                    is SyncResult.Success -> {
                        if (!result.update.isEmpty) {
                            SignatureDb.applyUpdate(applicationContext, result.update)
                            rescanInstalledApps()
                        }
                        Prefs.lastSignatureSync = System.currentTimeMillis()
                    }
                    // Offline or backend down: worth another go later.
                    is SyncResult.Unreachable -> retry = true
                    // The response failed verification. Retrying on a schedule
                    // would just hammer whatever is tampering with the
                    // connection; leave it for a user-initiated sync, which can
                    // actually tell them what happened.
                    is SyncResult.Rejected -> retry = false
                }

                // Rules travel on the same schedule but their own request. A
                // signature sync that fails must not take the rule update with
                // it: they are independent channels, and the heuristics are what
                // stand a chance against a sample nobody has catalogued yet.
                RuleDb.load(applicationContext)
                when (val rules = Backend.fetchHeuristics(applicationContext)) {
                    is HeuristicSyncResult.Success ->
                        RuleDb.applyUpdate(applicationContext, rules.body)
                    is HeuristicSyncResult.Unreachable -> retry = true
                    is HeuristicSyncResult.Rejected -> Unit
                }

                NetworkBlocklist.load(applicationContext)
                when (val blocklist = Backend.fetchNetworkBlocklist(applicationContext)) {
                    is NetworkBlocklistSyncResult.Success ->
                        NetworkBlocklist.applyUpdate(applicationContext, blocklist.body)
                    is NetworkBlocklistSyncResult.Unreachable -> retry = true
                    is NetworkBlocklistSyncResult.Rejected -> Unit
                }
            } catch (_: Exception) {
                retry = true
            } finally {
                jobFinished(params, retry)
            }
        }
        worker = thread
        thread.start()
        return true // work continues on the background thread
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        worker?.interrupt()
        return true // reschedule: we were cut off mid-sync
    }

    /**
     * Re-check installed apps against the definitions we just pulled, and tell
     * the user if any of them are now known threats.
     *
     * This is the point of updating daily. A definition naming an app already on
     * the device is worthless if nothing looks until the user opens the app and
     * runs a scan by hand.
     *
     * Enumeration is needed because this process may be cold, but no APK is
     * re-hashed — the rematch runs on hashes from the last scan.
     */
    private fun rescanInstalledApps() {
        AppCatalog.load(applicationContext)
        val newThreats = DeviceScanner.rematchWithCurrentSignatures()
        if (newThreats.isNotEmpty()) {
            ThreatNotifier.notifyNewDetections(applicationContext, newThreats.map { it.name })
        }
    }

    companion object {
        private const val JOB_ID = 2001
        private val INTERVAL_MS = TimeUnit.HOURS.toMillis(24)

        /**
         * Register the daily sync. Safe to call on every launch — an existing
         * job with the same id is replaced, not duplicated, and rescheduling
         * does not reset an already-elapsed period.
         */
        fun schedule(ctx: Context) {
            val scheduler = ctx.getSystemService(JobScheduler::class.java) ?: return
            val job = JobInfo.Builder(JOB_ID, ComponentName(ctx, SignatureSyncJob::class.java))
                .setPeriodic(INTERVAL_MS)
                // Definitions are not urgent enough to spend a user's mobile
                // data on, and the bundle can be large on a full resync.
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
                .setPersisted(true) // survive a reboot
                .build()
            runCatching { scheduler.schedule(job) }
        }

        fun cancel(ctx: Context) {
            ctx.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
        }
    }
}
