"""Train the permissions-only malware classifier on the MH-1M dataset.

This is the project's second model, distinct from ZeroDayClassifier: that one
weighs 18 evidence features the engine already computes; this one answers a
narrower question -- "does this app's requested-permission set look like
malware?" -- learned from 1,340,515 VirusTotal-labelled apps in MH-1M
(Malware-Hunter/MH-1M; the packaged permissions subset has 166 features).
Permissions alone are a weak signal, so the output is an evidence input to
verdict fusion, never an automatic verdict.

The on-device contract lives in the exported permission-features.json: the
Android side builds its input vector in EXACTLY that order. Never sort or
edit it after training -- a shuffled order lands every input on the wrong
weight and the score is noise.

Run:  python ml/train_mh1m_permissions.py
Out:  ml/models/mh1m-permissions/malware-permissions.tflite (+ schema/metadata)
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

SEED = 42
SAMPLES_PER_CLASS = 50_000  # balanced subset; full data is 1.22M benign / 119k malware
BATCH_SIZE = 512
EPOCHS = 30

DATASET_PATH = Path("ml/mh1m-permissions/amex-1M_binary-dataset-[permissions].npz")
OUTPUT_DIR = Path("ml/models/mh1m-permissions")


def load_balanced_subset() -> tuple[np.ndarray, np.ndarray, list[str]]:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH.resolve()}")

    print("loading MH-1M permissions dataset ...", flush=True)
    archive = np.load(DATASET_PATH, allow_pickle=True)

    required = {"data", "metadata", "metadata_feature_names", "feature_names"}
    missing = required.difference(archive.files)
    if missing:
        raise KeyError(f"dataset is missing keys: {sorted(missing)}")

    meta_cols = [
        v.decode("utf-8") if isinstance(v, bytes) else str(v)
        for v in archive["metadata_feature_names"]
    ]
    metadata = pd.DataFrame(archive["metadata"], columns=meta_cols)
    if "CLASS" not in metadata.columns:
        raise KeyError("CLASS column not found in metadata")
    labels = metadata["CLASS"].astype(np.int8).to_numpy()

    benign_idx = np.flatnonzero(labels == 0)
    malware_idx = np.flatnonzero(labels == 1)
    per_class = min(SAMPLES_PER_CLASS, len(benign_idx), len(malware_idx))
    if per_class < 1:
        raise ValueError("both benign and malware samples are required")

    rng = np.random.default_rng(SEED)
    selected = np.concatenate([
        rng.choice(benign_idx, size=per_class, replace=False),
        rng.choice(malware_idx, size=per_class, replace=False),
    ])
    rng.shuffle(selected)

    X = np.asarray(archive["data"][selected], dtype=np.float32)
    y = labels[selected].astype(np.float32)
    feature_names = [
        v.decode("utf-8") if isinstance(v, bytes) else str(v)
        for v in archive["feature_names"]
    ]

    print(f"selected {len(y):,} samples "
          f"({int((y == 0).sum())} benign / {int((y == 1).sum())} malware), "
          f"{X.shape[1]} features", flush=True)
    return X, y, feature_names


def build_model(n_features: int) -> tf.keras.Model:
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(n_features,), name="permissions"),
        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.Dropout(0.25),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dropout(0.15),
        tf.keras.layers.Dense(1, activation="sigmoid", name="malware_probability"),
    ])
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=0.001),
        loss="binary_crossentropy",
        metrics=[
            tf.keras.metrics.BinaryAccuracy(name="accuracy"),
            tf.keras.metrics.Precision(name="precision"),
            tf.keras.metrics.Recall(name="recall"),
            tf.keras.metrics.AUC(name="auc"),
        ],
    )
    return model


def main() -> int:
    np.random.seed(SEED)
    tf.random.set_seed(SEED)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    X, y, feature_names = load_balanced_subset()

    x_train, x_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.20, random_state=SEED, stratify=y)
    x_val, x_test, y_val, y_test = train_test_split(
        x_temp, y_temp, test_size=0.50, random_state=SEED, stratify=y_temp)
    print(f"split: train {x_train.shape}, val {x_val.shape}, test {x_test.shape}", flush=True)

    model = build_model(X.shape[1])
    callbacks = [
        tf.keras.callbacks.EarlyStopping(
            monitor="val_auc", mode="max", patience=5, restore_best_weights=True),
        tf.keras.callbacks.ModelCheckpoint(
            filepath=OUTPUT_DIR / "best-model.keras",
            monitor="val_auc", mode="max", save_best_only=True),
    ]
    model.fit(x_train, y_train, validation_data=(x_val, y_val),
              epochs=EPOCHS, batch_size=BATCH_SIZE, callbacks=callbacks, verbose=1)

    results = model.evaluate(x_test, y_test, batch_size=BATCH_SIZE,
                             return_dict=True, verbose=0)
    probs = model.predict(x_test, batch_size=BATCH_SIZE, verbose=0).reshape(-1)
    preds = (probs >= 0.5).astype(np.int8)

    print("\ntest metrics:")
    for name, value in results.items():
        print(f"  {name}: {value:.4f}")
    print("\nconfusion matrix:")
    print(confusion_matrix(y_test, preds))
    print("\nclassification report:")
    print(classification_report(y_test, preds, target_names=["benign", "malware"], digits=4))

    model.save(OUTPUT_DIR / "malware-permissions.keras")
    (OUTPUT_DIR / "permission-features.json").write_text(
        json.dumps(feature_names, indent=2) + "\n", encoding="utf-8")
    (OUTPUT_DIR / "model-metadata.json").write_text(json.dumps({
        "model_type": "MH-1M permissions classifier",
        "input_feature_count": len(feature_names),
        "threshold": 0.5,
        "classes": {"0": "benign", "1": "malware"},
        "training_samples_per_class": SAMPLES_PER_CLASS,
    }, indent=2) + "\n", encoding="utf-8")

    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    converter.optimizations = [tf.lite.Optimize.DEFAULT]
    tflite_path = OUTPUT_DIR / "malware-permissions.tflite"
    tflite_path.write_bytes(converter.convert())

    print(f"\nwrote {tflite_path} ({tflite_path.stat().st_size} bytes)")
    print(f"feature schema: {OUTPUT_DIR / 'permission-features.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
