package com.sentinel.antivirus.data.deep

import android.content.Context
import org.tensorflow.lite.Interpreter
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The zero-day classifier running on the TensorFlow Lite runtime.
 *
 * This is the same logistic model as [ZeroDayClassifier], but executed by the
 * real TFLite interpreter from a bundled `.tflite` file rather than by hand-
 * written Kotlin. The two agree to floating point -- the model was exported from
 * exactly these weights and checked against the closed-form logistic in
 * `ml/train_zeroday_model.py` -- so this is the production runtime and the Kotlin
 * version is the tested fallback for when the native library is unavailable.
 *
 * Loaded defensively: the TFLite runtime is a native library, and any problem
 * loading the model or the interpreter returns null, so the scan falls back to
 * the Kotlin model instead of failing. The interpreter itself cannot run in a
 * plain JVM unit test (it needs the native `.so`), which is why the pure-Kotlin
 * path is the one under test and this one is verified on a device.
 */
class TfliteZeroDayModel private constructor(private val interpreter: Interpreter) {

    /** Malicious probability for a feature vector in [ZeroDayClassifier.FEATURE_ORDER]. */
    fun predict(features: FloatArray): Float {
        val input = arrayOf(features)          // shape [1, F]
        val output = Array(1) { FloatArray(1) } // shape [1, 1]
        interpreter.run(input, output)
        return output[0][0]
    }

    companion object {
        private const val ASSET = "zeroday.tflite"

        /** Loads the model from assets, or null if the runtime is unavailable. */
        fun load(ctx: Context): TfliteZeroDayModel? = runCatching {
            val bytes = ctx.assets.open(ASSET).use { it.readBytes() }
            val buffer = ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder())
            buffer.put(bytes).rewind()
            TfliteZeroDayModel(Interpreter(buffer))
        }.getOrNull()
    }
}
