package com.sentinel.antivirus.data.deep

import com.sentinel.antivirus.data.PermissionVocabulary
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
                    permissions = friendlyPermissions(deep.components),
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

    /**
     * The friendly permission set for a statically-parsed manifest, derived the
     * same way [AppCatalog] derives it on the device: `uses-permission` entries
     * through [PermissionVocabulary.PERM_MAP], plus services guarded by a bind
     * permission (accessibility, notification listener) through
     * [PermissionVocabulary.SERVICE_BIND_PERMISSIONS]. Both sides read the same
     * maps, so an offline feature row cannot speak a different vocabulary than an
     * on-device one — the accessibility feature in particular now fires in both.
     */
    private fun friendlyPermissions(components: ComponentEvidence): Set<String> {
        val perms = components.permissions.mapNotNull { PermissionVocabulary.PERM_MAP[it] }.toMutableSet()
        components.components.forEach { c ->
            if (c.type == "service") {
                PermissionVocabulary.SERVICE_BIND_PERMISSIONS[c.permission]?.let(perms::add)
            }
        }
        return perms
    }
}
