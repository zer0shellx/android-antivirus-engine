"""Builds the on-device zero-day model as a TensorFlow Lite file.

The classifier is a logistic regression -- a single dense layer with a sigmoid,
which is exactly a one-neuron neural network. This script expresses it in Keras,
sets its weights to the expert prior the engine ships with, and exports a
`.tflite` the Android app runs through the TensorFlow Lite runtime.

Two honest notes carried from the Kotlin model:

- The default weights are an **expert prior**. When a labelled dataset exists
  (ml/features.csv, written by the FeatureDumpTest harness over the malicious
  and benign corpora), this script fits the weights on it instead -- pass
  --features to point elsewhere. Without the dataset the prior is what ships,
  described as a prior rather than dressed up as fitted.
- The feature ORDER must match `ZeroDayClassifier.FEATURE_ORDER` in the app,
  byte for byte, or every value lands on the wrong weight. It is duplicated here
  deliberately and asserted against the exported model's input size.

Run:  python ml/train_zeroday_model.py
Out:  android-app/app/src/main/assets/zeroday.tflite
"""

from __future__ import annotations

import argparse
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


def load_dataset(path: Path) -> tuple[np.ndarray, np.ndarray]:
    """Read the CSV the FeatureDumpTest harness writes: file,label,<features...>.

    Labels are the operator's word about each corpus ("malware"/"benign"),
    mapped to 1/0. Feature columns are matched by name against FEATURE_ORDER,
    so a column shuffle in the harness cannot silently scramble the data.
    """
    import csv

    # The FeatureDumpTest harness appends, and only writes a header to an empty
    # file. Re-running the dump without clearing features.csv therefore duplicates
    # rows silently, which would quietly bias the fit toward whatever was dumped
    # twice. Dedupe by file name (the first column) and report it, so a stale CSV
    # is caught here instead of skewing the model.
    X, y, seen, duplicates = [], [], set(), 0
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [f for f in FEATURE_ORDER if f not in (reader.fieldnames or [])]
        assert not missing, f"{path} is missing feature columns: {missing}"
        for row in reader:
            name = row.get("file", "").strip()
            if name and name in seen:
                duplicates += 1
                continue
            if name:
                seen.add(name)
            label = row["label"].strip().lower()
            assert label in ("malware", "benign"), f"unknown label {label!r} in {path}"
            X.append([float(row[f]) for f in FEATURE_ORDER])
            y.append(1.0 if label == "malware" else 0.0)
    assert X, f"no rows in {path}"
    if duplicates:
        print(f"  note: dropped {duplicates} duplicate row(s) -- {path.name} was appended more than once")
    return np.array(X, np.float32), np.array(y, np.float32)


def train(model: tf.keras.Model, X: np.ndarray, y: np.ndarray) -> None:
    """Fit the logistic layer on real labelled feature vectors.

    Starts from the expert prior already baked into the model: fitting nudges
    informed weights toward the data rather than rediscovering them from zero,
    and on a small corpus that regularises the result for free.
    """
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=0.05),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    model.fit(X, y, epochs=400, batch_size=32, verbose=0)

    p = model.predict(X, verbose=0).flatten()
    pred = p >= 0.5
    mal = y == 1.0
    print(f"trained on {len(y)} rows ({int(mal.sum())} malware, {int((~mal).sum())} benign)")
    print(f"  overall accuracy : {(pred == y).mean() * 100:.1f}%")
    print(f"  malware recall   : {(pred[mal] == True).mean() * 100:.1f}%")
    print(f"  benign accepted  : {(pred[~mal] == False).mean() * 100:.1f}%")
    learned = dict(zip(FEATURE_ORDER, model.get_layer("malicious").get_weights()[0].flatten()))
    top = sorted(learned.items(), key=lambda kv: -kv[1])[:5]
    print("  strongest weights: " + ", ".join(f"{k}={v:+.2f}" for k, v in top))

    # Honesty about what the fit could and could not touch. A feature that never
    # varies across the corpus has zero gradient, so its weight stays exactly at
    # the expert prior no matter how long we train. Device-only evidence
    # (reputation, installer, signer history) is left at its default by the
    # offline dump, so those columns are constant here -- their weights ship as
    # the prior, not as data-derived numbers, and that must not be dressed up.
    constant = [FEATURE_ORDER[i] for i in range(X.shape[1]) if np.ptp(X[:, i]) == 0.0]
    if constant:
        print("  never varied in corpus, weight stays the expert prior: "
              + ", ".join(f"{c}={learned[c]:+.2f}" for c in constant))


def cross_validate(X: np.ndarray, y: np.ndarray, k: int = 5) -> None:
    """Stratified k-fold estimate of how the fit generalises to unseen apps.

    The in-sample metrics train() prints show only that the pipeline fits; they
    say nothing about new apps. Here each fold rebuilds the model from the expert
    prior and fits on k-1 folds, exactly as the shipped model is fit, then scores
    the held-out fold it never saw. Pooling those held-out predictions gives the
    honest generalisation number -- this is the cross-validated column in
    docs/detection-rate.md, and it is reproducible from this script.
    """
    rng = np.random.default_rng(0)

    # Stratified folds: split each class's indices separately so every fold keeps
    # the corpus's malware/benign balance instead of drifting by chance.
    folds: list[list[int]] = [[] for _ in range(k)]
    for cls in (0.0, 1.0):
        idx = np.where(y == cls)[0]
        rng.shuffle(idx)
        for i, sample in enumerate(idx):
            folds[i % k].append(int(sample))

    y_true, y_pred = [], []
    for f in range(k):
        test_idx = np.array(folds[f], dtype=int)
        train_idx = np.array([i for g in range(k) if g != f for i in folds[g]], dtype=int)
        if test_idx.size == 0 or train_idx.size == 0:
            continue
        fold_model = build_model()
        fold_model.compile(
            optimizer=tf.keras.optimizers.Adam(learning_rate=0.05),
            loss="binary_crossentropy",
        )
        fold_model.fit(X[train_idx], y[train_idx], epochs=400, batch_size=32, verbose=0)
        p = fold_model.predict(X[test_idx], verbose=0).flatten()
        y_pred.extend((p >= 0.5).tolist())
        y_true.extend(y[test_idx].tolist())

    truth = np.array(y_true) == 1.0
    pred = np.array(y_pred, dtype=bool)
    print(f"{k}-fold cross-validation ({truth.size} held-out predictions):")
    print(f"  overall accuracy : {(pred == truth).mean() * 100:.1f}%")
    if truth.any():
        print(f"  malware recall   : {pred[truth].mean() * 100:.1f}%")
    if (~truth).any():
        print(f"  benign accepted  : {(~pred[~truth]).mean() * 100:.1f}%")


def export(model: tf.keras.Model) -> bytes:
    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    return converter.convert()


def verify(model: tf.keras.Model, tflite_bytes: bytes, trained: bool) -> None:
    """Run the exported model against the closed-form logistic to prove equality.

    The weights come from the model itself, not the prior constants, so this
    holds whether the model shipped the prior or was just fit on data.
    """
    interpreter = tf.lite.Interpreter(model_content=tflite_bytes)
    interpreter.allocate_tensors()
    in_detail = interpreter.get_input_details()[0]
    out_detail = interpreter.get_output_details()[0]

    assert in_detail["shape"][-1] == len(FEATURE_ORDER), "input size != feature count"

    w_arr, b_arr = model.get_layer("malicious").get_weights()
    w = w_arr.flatten().astype(np.float32)
    bias = float(b_arr[0])

    rng = np.random.default_rng(0)
    for _ in range(200):
        x = rng.random(len(FEATURE_ORDER)).astype(np.float32)
        interpreter.set_tensor(in_detail["index"], x.reshape(1, -1))
        interpreter.invoke()
        got = float(interpreter.get_tensor(out_detail["index"])[0][0])
        expected = 1.0 / (1.0 + np.exp(-(float(w @ x) + bias)))
        assert abs(got - expected) < 1e-5, f"tflite {got} != logistic {expected}"

    # A benign (all-zero) vector must score below a loaded (all-one) one. The
    # prior is far sharper than that, so keep its strict bounds; a fitted model
    # is only held to the ordering its training data actually guarantees.
    def score(vec):
        interpreter.set_tensor(in_detail["index"], np.array(vec, np.float32).reshape(1, -1))
        interpreter.invoke()
        return float(interpreter.get_tensor(out_detail["index"])[0][0])

    low, high = score([0.0] * len(FEATURE_ORDER)), score([1.0] * len(FEATURE_ORDER))
    if trained:
        # Fitting can move the numbers, but two floors must hold or the model is
        # broken regardless of the data: an app with no evidence at all cannot be
        # called malicious, and an app that trips every feature cannot be called
        # benign. `low < high` alone would pass a model that fit backwards.
        assert low < high, f"benign {low:.3f} not below malicious {high:.3f}"
        assert low < 0.5, f"no-evidence app scored malicious ({low:.3f})"
        assert high >= 0.5, f"every-feature app scored benign ({high:.3f})"
    else:
        assert low < 0.05, "benign scored high"
        assert high > 0.99, "malicious scored low"


def main() -> int:
    os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--features",
        default=str(Path(__file__).resolve().parent / "features.csv"),
        help="CSV of labelled feature vectors from FeatureDumpTest; "
             "when absent the expert prior ships unchanged",
    )
    args = parser.parse_args()

    model = build_model()
    dataset = Path(args.features)
    trained = dataset.is_file()
    if trained:
        X, y = load_dataset(dataset)
        train(model, X, y)
        cross_validate(X, y)
    else:
        print(f"no dataset at {dataset} -- exporting the expert prior unchanged")
    tflite_bytes = export(model)
    verify(model, tflite_bytes, trained)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(tflite_bytes)
    print(f"wrote {OUT.relative_to(OUT.parents[3])} ({len(tflite_bytes)} bytes)")
    kind = "fitted model" if trained else "logistic prior"
    print(f"features: {len(FEATURE_ORDER)}, verified equal to the {kind}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
