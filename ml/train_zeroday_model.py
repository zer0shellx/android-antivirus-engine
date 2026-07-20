"""Builds the on-device zero-day model as a TensorFlow Lite file.

The classifier is a logistic regression -- a single dense layer with a sigmoid,
which is exactly a one-neuron neural network. This script expresses it in Keras,
sets its weights to the expert prior the engine ships with, and exports a
`.tflite` the Android app runs through the TensorFlow Lite runtime.

Two honest notes carried from the Kotlin model:

- The weights are an **expert prior**, not the result of training on a labelled
  corpus. `train()` shows exactly where real fitting would slot in -- swap the
  hand-set weights for `model.fit(X, y, ...)` on real benign/malicious feature
  vectors and re-export. The pipeline, the feature order, and the on-device
  runtime do not change; only the numbers do.
- The feature ORDER must match `ZeroDayClassifier.FEATURE_ORDER` in the app,
  byte for byte, or every value lands on the wrong weight. It is duplicated here
  deliberately and asserted against the exported model's input size.

Run:  python ml/train_zeroday_model.py
Out:  android-app/app/src/main/assets/zeroday.tflite
"""

from __future__ import annotations

import os
from pathlib import Path

import numpy as np
import tensorflow as tf

# Must equal ZeroDayClassifier.FEATURE_ORDER in the Android app.
FEATURE_ORDER = [
    "reputation_flag", "taint_flow", "hidden_payload", "signer_anomaly",
    "packed", "dynamic_loader", "dangerous_permissions", "runtime_exec",
    "suspicious_tld", "obfuscation", "crypto_address", "emulator_aware",
    "high_entropy", "debug_cert", "installer_unknown", "exported_unprotected",
    "reflection", "native_code",
]

# The expert prior: weight per feature, in FEATURE_ORDER, and the bias. These are
# the same numbers as the Kotlin model, so the two agree to floating point.
WEIGHTS = {
    "reputation_flag": 2.6, "taint_flow": 2.3, "hidden_payload": 2.1,
    "signer_anomaly": 2.0, "packed": 1.6, "dynamic_loader": 1.6,
    "dangerous_permissions": 1.5, "runtime_exec": 1.4, "suspicious_tld": 1.3,
    "obfuscation": 1.2, "crypto_address": 1.2, "emulator_aware": 1.0,
    "high_entropy": 1.0, "debug_cert": 0.9, "installer_unknown": 0.8,
    "exported_unprotected": 0.7, "reflection": 0.6, "native_code": 0.5,
}
BIAS = -4.5

OUT = Path(__file__).resolve().parent.parent / "android-app/app/src/main/assets/zeroday.tflite"


def build_model() -> tf.keras.Model:
    """A one-layer sigmoid model with the prior weights baked in."""
    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(len(FEATURE_ORDER),), name="features"),
            tf.keras.layers.Dense(1, activation="sigmoid", name="malicious"),
        ]
    )
    w = np.array([[WEIGHTS[name]] for name in FEATURE_ORDER], dtype=np.float32)  # (F, 1)
    b = np.array([BIAS], dtype=np.float32)
    model.get_layer("malicious").set_weights([w, b])
    return model


def train(model: tf.keras.Model) -> None:
    """Where real fitting goes.

    Left as a no-op prior: with a labelled dataset of benign and malicious
    feature vectors this becomes model.fit(X, y, epochs=..., ...), and the export
    below is unchanged. Without that dataset the prior is what ships, and it is
    described as a prior rather than dressed up as fitted.
    """
    return None


def export(model: tf.keras.Model) -> bytes:
    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    return converter.convert()


def verify(tflite_bytes: bytes) -> None:
    """Run the exported model against the closed-form logistic to prove equality."""
    interpreter = tf.lite.Interpreter(model_content=tflite_bytes)
    interpreter.allocate_tensors()
    in_detail = interpreter.get_input_details()[0]
    out_detail = interpreter.get_output_details()[0]

    assert in_detail["shape"][-1] == len(FEATURE_ORDER), "input size != feature count"

    rng = np.random.default_rng(0)
    w = np.array([WEIGHTS[n] for n in FEATURE_ORDER], dtype=np.float32)
    for _ in range(200):
        x = rng.random(len(FEATURE_ORDER)).astype(np.float32)
        interpreter.set_tensor(in_detail["index"], x.reshape(1, -1))
        interpreter.invoke()
        got = float(interpreter.get_tensor(out_detail["index"])[0][0])
        expected = 1.0 / (1.0 + np.exp(-(float(w @ x) + BIAS)))
        assert abs(got - expected) < 1e-5, f"tflite {got} != logistic {expected}"

    # A benign (all-zero) vector must score low; a strong one must score high.
    def score(vec):
        interpreter.set_tensor(in_detail["index"], np.array(vec, np.float32).reshape(1, -1))
        interpreter.invoke()
        return float(interpreter.get_tensor(out_detail["index"])[0][0])

    assert score([0.0] * len(FEATURE_ORDER)) < 0.05, "benign scored high"
    assert score([1.0] * len(FEATURE_ORDER)) > 0.99, "malicious scored low"


def main() -> int:
    os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
    model = build_model()
    train(model)
    tflite_bytes = export(model)
    verify(tflite_bytes)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(tflite_bytes)
    print(f"wrote {OUT.relative_to(OUT.parents[3])} ({len(tflite_bytes)} bytes)")
    print(f"features: {len(FEATURE_ORDER)}, verified equal to the logistic prior")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
