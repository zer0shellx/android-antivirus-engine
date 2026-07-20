package com.sentinel.antivirus.data.deep

import kotlin.math.exp
import kotlin.math.min

/**
 * A machine-learned second opinion on an app.
 *
 * The rules answer "does this app match a known bad shape". This answers a
 * different question — "how much does the whole picture *look like* malware" —
 * by weighing many weak features together the way a model does, so a sample that
 * trips no single rule but leans malicious on a dozen features can still be
 * flagged. That is the zero-day case: no signature, no single rule, but a
 * profile the model has learned to distrust.
 *
 * It is a logistic regression: `p = sigmoid(bias + Σ wᵢxᵢ)`. Real, on-device,
 * and tiny — a linear model in a few kilobytes rather than a multi-megabyte
 * neural-network runtime, which keeps the shrunk APK small and the inference
 * instant. The features are the evidence the scan already gathered, so scoring
 * costs no extra work.
 *
 * The honesty this owes: the default weights are an **expert prior**, not the
 * product of training on a labelled corpus. They encode which features are known
 * to indicate malware, so the model is sensible from day one — but real accuracy
 * numbers need a real malicious-and-benign dataset to fit against, which this
 * project does not have. [LogisticModel] takes its weights as data precisely so
 * a trained model can replace the prior without touching anything else. Until
 * then this is a working classifier with an informed prior, described as such
 * rather than dressed up as a validated detector.
 */
data class MlPrediction(
    /** False when there was not enough evidence to score (no deep scan). */
    val scored: Boolean,
    /** 0..1 probability the app is malicious. */
    val probability: Double,
    /** The features that pushed the score up most, for explainability. */
    val topFactors: List<String>
) {
    companion object {
        val NONE = MlPrediction(scored = false, probability = 0.0, topFactors = emptyList())
    }
}

/** A logistic-regression model over named features. Weights are data, so swappable. */
class LogisticModel(private val weights: Map<String, Double>, private val bias: Double) {

    /** Probability from a feature map, plus the top positive contributors. */
    fun predict(features: Map<String, Double>): Pair<Double, List<String>> {
        var z = bias
        val contributions = ArrayList<Pair<String, Double>>()
        for ((name, value) in features) {
            val w = weights[name] ?: continue
            val c = w * value
            z += c
            if (c > 0.0) contributions.add(name to c)
        }
        val p = 1.0 / (1.0 + exp(-z))
        val top = contributions.sortedByDescending { it.second }.take(3).map { it.first }
        return p to top
    }
}

object ZeroDayClassifier {

    /**
     * The canonical feature order.
     *
     * The one source of truth shared by the pure-Kotlin model, the TensorFlow
     * Lite model, and the Python training script. A model is just weights in an
     * order; if the order the app feeds differs from the order the model was
     * trained in, every input lands on the wrong weight and the score is noise.
     * So the order is named once, here, and everything reads it.
     */
    val FEATURE_ORDER = listOf(
        "reputation_flag", "taint_flow", "hidden_payload", "signer_anomaly",
        "packed", "dynamic_loader", "dangerous_permissions", "runtime_exec",
        "suspicious_tld", "obfuscation", "crypto_address", "emulator_aware",
        "high_entropy", "debug_cert", "installer_unknown", "exported_unprotected",
        "reflection", "native_code"
    )

    /** The feature values as a vector in [FEATURE_ORDER], for a tensor input. */
    fun featureVector(e: ScanEvidence): FloatArray {
        val f = features(e)
        return FloatArray(FEATURE_ORDER.size) { (f[FEATURE_ORDER[it]] ?: 0.0).toFloat() }
    }

    /** Dangerous permission names, matched against the friendly permission set. */
    private val DANGEROUS_PERMISSIONS = setOf(
        "SMS", "Accessibility", "Overlay", "Admin", "Location", "Contacts",
        "Call Log", "Microphone", "Camera", "Storage"
    )

    /**
     * The expert-prior weights. Positive: every feature raises suspicion. The
     * bias is strongly negative so an app with none of them scores near zero.
     * These are the numbers a trained model would replace.
     */
    private val DEFAULT_MODEL = LogisticModel(
        weights = mapOf(
            "reputation_flag" to 2.6,
            "taint_flow" to 2.3,
            "hidden_payload" to 2.1,
            "signer_anomaly" to 2.0,
            "packed" to 1.6,
            "dynamic_loader" to 1.6,
            "dangerous_permissions" to 1.5,
            "runtime_exec" to 1.4,
            "suspicious_tld" to 1.3,
            "obfuscation" to 1.2,
            "crypto_address" to 1.2,
            "emulator_aware" to 1.0,
            "high_entropy" to 1.0,
            "debug_cert" to 0.9,
            "installer_unknown" to 0.8,
            "exported_unprotected" to 0.7,
            "reflection" to 0.6,
            "native_code" to 0.5
        ),
        bias = -4.5
    )

    fun classify(
        e: ScanEvidence,
        tflite: TfliteZeroDayModel? = null,
        model: LogisticModel = DEFAULT_MODEL
    ): MlPrediction {
        // Without a deep scan the features are mostly absent, so the model would
        // score a fully-analysed benign app and a barely-read one alike. Refuse
        // rather than emit a misleading number.
        if (!e.deepComplete) return MlPrediction.NONE

        // The Kotlin model always runs: it gives the per-feature contribution
        // ranking that names the top factors, which the tensor output does not.
        val (kotlinP, factors) = model.predict(features(e))

        // When the TFLite runtime is loaded, its probability is the one reported
        // -- the real on-device model. It equals the Kotlin probability by
        // construction (same weights, verified at export), so the fallback is
        // seamless when the native library is absent.
        val probability = tflite?.let { runCatching { it.predict(featureVector(e)).toDouble() }
            .getOrDefault(kotlinP) } ?: kotlinP

        return MlPrediction(scored = true, probability = probability, topFactors = factors)
    }

    /** Turns the scan evidence into the model's feature vector, values in 0..1. */
    fun features(e: ScanEvidence): Map<String, Double> {
        val api = e.apiCalls
        fun apiHas(vararg needles: String) =
            if (needles.any { n -> api.any { it.contains(n, ignoreCase = true) } }) 1.0 else 0.0

        return mapOf(
            "reputation_flag" to bin(e.reputation.flagged || e.reputation.hasFlaggedIndicator),
            "taint_flow" to bin(e.taint.complete && e.taint.flows.isNotEmpty()),
            "hidden_payload" to bin(e.evasion.hiddenPayloads.isNotEmpty()),
            "signer_anomaly" to bin(e.signerChanged || e.splitSignerMismatch),
            "packed" to bin(e.evasion.packed),
            "dynamic_loader" to apiHas("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader"),
            "dangerous_permissions" to
                min(1.0, e.permissions.count { it in DANGEROUS_PERMISSIONS } / 3.0),
            "runtime_exec" to apiHas("Runtime;->exec", "ProcessBuilder"),
            "suspicious_tld" to min(1.0, e.ioc.suspiciousTlds.size / 2.0),
            "obfuscation" to (e.evasion.obfuscationScore / 100.0),
            "crypto_address" to bin(e.ioc.cryptoAddresses.isNotEmpty()),
            "emulator_aware" to bin(e.evasion.emulatorChecks.isNotEmpty()),
            "high_entropy" to (e.maxEntropy / 8.0).coerceIn(0.0, 1.0),
            "debug_cert" to bin(e.certificate.complete && e.certificate.debugCertificate),
            "installer_unknown" to bin(e.installerUnknown),
            "exported_unprotected" to
                min(1.0, e.components.exportedUnprotected.size / 3.0),
            "reflection" to apiHas("Method;->invoke", "Class;->forName", "getDeclaredMethod"),
            "native_code" to bin(e.nativeLibCount > 0)
        )
    }

    private fun bin(b: Boolean): Double = if (b) 1.0 else 0.0
}
