package com.sentinel.antivirus.data.deep

import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * Dumps the zero-day model's feature vector for every APK in a corpus, as CSV,
 * so the model can be fit on real data instead of shipping only the expert
 * prior. Run once per corpus, pointing the output at the same file each time —
 * rows append, so the malicious and benign halves land in one dataset:
 *
 *     gradle testDebugUnitTest --tests '*FeatureDumpTest*' \
 *         -Davengine.corpus=/path/to/apks \
 *         -Davengine.corpus.label=malware \
 *         -Davengine.features.out=/path/to/features.csv
 *
 * The evidence is assembled exactly the way the offline file scan does it
 * (see ApkScanner): what the APK itself carries, with device-only facts
 * (installer, on-device reputation, signer history) left at their defaults
 * rather than invented. The label column is the operator's word about the
 * corpus, written verbatim — the harness cannot know what it was handed.
 *
 * Nothing here asserts; it reports. Fitting happens in ml/train_zeroday_model.py.
 */
class FeatureDumpTest {

    private val corpusPath: String? = System.getProperty("avengine.corpus")
    private val label: String = System.getProperty("avengine.corpus.label") ?: "unlabelled"
    private val outPath: String? = System.getProperty("avengine.features.out")

    @Test
    fun `dump feature vectors for a corpus`() {
        assumeTrue("No corpus supplied; pass -Davengine.corpus=<dir>.", corpusPath != null)
        assumeTrue("No output supplied; pass -Davengine.features.out=<csv>.", outPath != null)
        val dir = File(corpusPath!!)
        assumeTrue("Corpus directory not found: $corpusPath", dir.isDirectory)

        val apks = dir.walkTopDown().filter { it.isFile && it.extension.lowercase() == "apk" }.toList()
        assumeTrue("No .apk files under $corpusPath", apks.isNotEmpty())

        val out = File(outPath!!)
        out.parentFile?.mkdirs()
        val header = !out.exists() || out.length() == 0L
        var written = 0
        var unreadable = 0

        java.io.FileWriter(out, /* append = */ true).buffered().use { w ->
            if (header) {
                w.write("file,label," + ZeroDayClassifier.FEATURE_ORDER.joinToString(","))
                w.newLine()
            }
            for (apk in apks) {
                val deep = ApkInspector.inspect(apk)
                if (!deep.complete && !deep.codeless) {
                    unreadable++
                    continue
                }
                val evidence = ScanEvidence(
                    permissions = deep.components.permissions.mapNotNull { PERM_MAP[it] }.toSet(),
                    strings = deep.strings,
                    apiCalls = deep.apiCalls,
                    certificate = deep.certificate,
                    splitSignerMismatch = deep.splitSignerMismatch,
                    ioc = deep.ioc,
                    components = deep.components,
                    native = deep.native,
                    evasion = deep.evasion,
                    taint = deep.taint,
                    nativeLibCount = deep.nativeLibs.size,
                    maxEntropy = deep.maxEntropy,
                    deepComplete = true
                )
                val features = ZeroDayClassifier.features(evidence)
                val values = ZeroDayClassifier.FEATURE_ORDER.joinToString(",") {
                    "%.4f".format(features[it] ?: 0.0)
                }
                w.write("${apk.name},$label,$values")
                w.newLine()
                written++
            }
        }

        println("\n=== feature dump: $label ===")
        println("files found : ${apks.size}")
        println("rows written: $written -> $outPath")
        println("unreadable  : $unreadable")
    }

    companion object {
        /**
         * Android permission constant -> friendly name. Mirrors AppCatalog.PERM_MAP
         * in the app, which cannot load on a plain JVM (it is an Android-bound
         * object); the two must agree or offline rows would speak a different
         * vocabulary than on-device ones.
         */
        private val PERM_MAP = mapOf(
            "android.permission.CAMERA" to "Camera",
            "android.permission.RECORD_AUDIO" to "Microphone",
            "android.permission.ACCESS_FINE_LOCATION" to "Location",
            "android.permission.ACCESS_COARSE_LOCATION" to "Location",
            "android.permission.ACCESS_BACKGROUND_LOCATION" to "Location",
            "android.permission.READ_SMS" to "SMS",
            "android.permission.SEND_SMS" to "SMS",
            "android.permission.RECEIVE_SMS" to "SMS",
            "android.permission.READ_CONTACTS" to "Contacts",
            "android.permission.WRITE_CONTACTS" to "Contacts",
            "android.permission.READ_EXTERNAL_STORAGE" to "Storage",
            "android.permission.WRITE_EXTERNAL_STORAGE" to "Storage",
            "android.permission.MANAGE_EXTERNAL_STORAGE" to "Storage",
            "android.permission.READ_MEDIA_IMAGES" to "Storage",
            "android.permission.READ_MEDIA_VIDEO" to "Storage",
            "android.permission.READ_MEDIA_AUDIO" to "Storage",
            "android.permission.READ_PHONE_STATE" to "Phone",
            "android.permission.CALL_PHONE" to "Phone",
            "android.permission.READ_CALL_LOG" to "Phone",
            "android.permission.BLUETOOTH" to "Bluetooth",
            "android.permission.BLUETOOTH_CONNECT" to "Bluetooth",
            "android.permission.BLUETOOTH_SCAN" to "Bluetooth",
            "android.permission.SYSTEM_ALERT_WINDOW" to "Overlay",
            "android.permission.REQUEST_INSTALL_PACKAGES" to "Package Install"
        )
    }
}
