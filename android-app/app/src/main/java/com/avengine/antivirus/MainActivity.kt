package com.avengine.antivirus

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.avengine.antivirus.databinding.ActivityMainBinding
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var signatureRepository: SignatureRepository
    private lateinit var scanEngine: ScanEngine
    private lateinit var quarantineManager: QuarantineManager
    private lateinit var telemetryClient: TelemetryClient

    private var scanTreeUri: android.net.Uri? = null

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
            log("Folder selected: $uri")
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        signatureRepository = SignatureRepository(applicationContext)
        scanEngine = ScanEngine(applicationContext)
        quarantineManager = QuarantineManager(applicationContext)
        telemetryClient = TelemetryClient(applicationContext)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        val bundle = signatureRepository.currentBundle()
        binding.tvStatus.text =
            "Signature bundle v${bundle.version} (${bundle.signatures.size} entries) loaded"

        binding.btnPickFolder.setOnClickListener { folderPickerLauncher.launch(null) }
        binding.btnScan.setOnClickListener { runScan() }
        binding.btnSync.setOnClickListener { syncSignatures() }
    }

    private fun runScan() {
        val treeUri = scanTreeUri ?: return
        binding.btnScan.isEnabled = false
        log("Scanning...")

        lifecycleScope.launch {
            val bundle = signatureRepository.currentBundle()
            val matches = scanEngine.scan(treeUri, bundle.signatures)

            if (matches.isEmpty()) {
                log("Scan complete: no threats found.")
            } else {
                matches.forEach { match ->
                    val quarantined = quarantineManager.quarantine(match)
                    telemetryClient.report(match)
                    log(
                        "THREAT: ${match.signature.name} (${match.signature.severity}) " +
                            "in ${match.fileName} -> quarantined=${quarantined != null}"
                    )
                }
                log("Scan complete: ${matches.size} threat(s) found and quarantined.")
            }
            binding.btnScan.isEnabled = true
        }
    }

    private fun syncSignatures() {
        log("Syncing signatures from backend...")
        lifecycleScope.launch {
            runCatching { signatureRepository.refreshFromBackend() }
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
