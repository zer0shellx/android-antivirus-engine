package com.avengine.antivirus.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.avengine.antivirus.data.network.ApiClient
import com.avengine.antivirus.data.repository.AndroidSignatureRepository
import com.avengine.antivirus.data.repository.BackendTelemetryReporter
import com.avengine.antivirus.databinding.ActivityMainBinding
import com.avengine.antivirus.domain.ports.SignatureRepository
import com.avengine.antivirus.domain.usecase.AnalyzeApkUseCase
import com.avengine.antivirus.domain.usecase.HandleThreatUseCase
import com.avengine.antivirus.domain.usecase.PermissionRiskScorer
import com.avengine.antivirus.domain.usecase.ScanFolderUseCase
import com.avengine.antivirus.domain.usecase.SyncSignaturesUseCase
import com.avengine.antivirus.platform.AndroidApkAnalyzer
import com.avengine.antivirus.platform.AndroidFileScanner
import com.avengine.antivirus.platform.AndroidQuarantineRepository
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var signatureRepository: SignatureRepository
    private lateinit var scanFolderUseCase: ScanFolderUseCase<Uri>
    private lateinit var handleThreatUseCase: HandleThreatUseCase<Uri>
    private lateinit var syncSignaturesUseCase: SyncSignaturesUseCase
    private lateinit var analyzeApkUseCase: AnalyzeApkUseCase<Uri>

    private var scanTreeUri: Uri? = null

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* no-op either way */ }

    private val folderPickerLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
            scanTreeUri = uri
            binding.btnScan.isEnabled = true
            binding.btnAnalyzeApks.isEnabled = true
            log("Folder selected: $uri")
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        wireDependencies()
        requestNotificationPermissionIfNeeded()
        renderSignatureStatus()

        binding.btnPickFolder.setOnClickListener { folderPickerLauncher.launch(null) }
        binding.btnScan.setOnClickListener { runScan() }
        binding.btnAnalyzeApks.setOnClickListener { runApkAnalysis() }
        binding.btnSync.setOnClickListener { syncSignatures() }
    }

    private fun wireDependencies() {
        val apiService = ApiClient.service
        val fileScanner = AndroidFileScanner(applicationContext)
        signatureRepository = AndroidSignatureRepository(applicationContext, apiService)
        scanFolderUseCase = ScanFolderUseCase(
            signatureRepository = signatureRepository,
            fileScanner = fileScanner,
        )
        handleThreatUseCase = HandleThreatUseCase(
            quarantineRepository = AndroidQuarantineRepository(applicationContext),
            telemetryReporter = BackendTelemetryReporter(applicationContext, apiService),
        )
        syncSignaturesUseCase = SyncSignaturesUseCase(signatureRepository)
        analyzeApkUseCase = AnalyzeApkUseCase(
            fileScanner = fileScanner,
            apkAnalyzer = AndroidApkAnalyzer(applicationContext),
            riskScorer = PermissionRiskScorer(),
        )
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun renderSignatureStatus() {
        val bundle = signatureRepository.currentBundle()
        binding.tvStatus.text =
            "Signature bundle v${bundle.version} (${bundle.signatures.size} entries) loaded"
    }

    private fun runScan() {
        val treeUri = scanTreeUri ?: return
        binding.btnScan.isEnabled = false
        log("Scanning...")

        lifecycleScope.launch {
            runCatching {
                val matches = scanFolderUseCase.scan(treeUri)
                if (matches.isEmpty()) {
                    log("Scan complete: no threats found.")
                    return@runCatching
                }

                matches.forEach { match ->
                    val result = handleThreatUseCase.handle(match)
                    log(
                        "THREAT: ${match.signature.name} (${match.signature.severity}) " +
                            "in ${match.file.fileName} matched=${match.matchedHashType} " +
                            "-> quarantined=${result.quarantine.quarantined}"
                    )
                    if (result.quarantine.reason != null) {
                        log("Quarantine warning: ${result.quarantine.reason}")
                    }
                }
                log("Scan complete: ${matches.size} threat(s) found.")
            }.onFailure { error ->
                log("Scan failed: ${error.message}")
            }
            binding.btnScan.isEnabled = true
        }
    }

    private fun runApkAnalysis() {
        val treeUri = scanTreeUri ?: return
        binding.btnAnalyzeApks.isEnabled = false
        log("Analyzing APKs...")

        lifecycleScope.launch {
            runCatching {
                val reports = analyzeApkUseCase.analyze(treeUri)
                if (reports.isEmpty()) {
                    log("APK analysis complete: no analyzable APKs found.")
                    return@runCatching
                }

                reports.forEach { report ->
                    val reasons = report.risk.reasons.joinToString(", ").ifBlank { "None" }
                    log(
                        "APK: ${report.metadata.packageName}\n" +
                            "Version: ${report.metadata.versionName ?: "unknown"} " +
                            "(${report.metadata.versionCode})\n" +
                            "Verdict: ${report.risk.level}\n" +
                            "Risk score: ${report.risk.riskScore}\n" +
                            "Reasons: $reasons\n" +
                            "Permissions: ${report.metadata.permissions.size}\n" +
                            "Exported components: ${report.metadata.exportedComponents.size}"
                    )
                }
                log("APK analysis complete: ${reports.size} APK report(s).")
            }.onFailure { error ->
                log("APK analysis failed: ${error.message}")
            }
            binding.btnAnalyzeApks.isEnabled = true
        }
    }

    private fun syncSignatures() {
        log("Syncing signatures from backend...")
        lifecycleScope.launch {
            runCatching { syncSignaturesUseCase.sync() }
                .onSuccess { bundle ->
                    binding.tvStatus.text =
                        "Signature bundle v${bundle.version} (${bundle.signatures.size} entries) loaded"
                    log("Sync complete: now on bundle v${bundle.version}")
                }
                .onFailure { log("Sync failed: ${it.message}") }
        }
    }

    private fun log(message: String) {
        binding.tvResults.append("$message\n")
    }
}
