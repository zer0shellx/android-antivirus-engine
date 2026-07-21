# Detection Rate and Model Training Results

Real-corpus evaluation of the engine, replacing fixture-based claims with
measured ones. Everything here is reproducible from the commands at the end.

## Corpora

| Corpus | Source | Size | Purpose |
|--------|--------|------|---------|
| Malware | MalwareBazaar (abuse.ch), recent APK submissions | 120 samples (1.3 GB) | detection rate + malicious training half |
| Benign | F-Droid repository (curated open source) | 60 APKs | benign training half |

Families observed in the malware batch include Konfety, GoldDigger, Arsink,
BtmobRAT, SaferRAT and IRATA. Samples were only ever read statically, never
executed. The corpus folder must sit on a Windows Defender exclusion or the
host AV quarantines samples mid-run — which is the host AV working correctly,
not a defect of the measurement.

## Static detection rate (rule engine)

Measured by `CorpusEvaluationTest` against the 120-sample malware corpus:

```text
files found      : 120
analysed         : 39
unreadable       : 81

HIGH_RISK (>=70) : 26  (66.67%)
SUSPICIOUS (>=30): 13  (33.33%)
CLEAN            : 0
```

**Of the 39 samples static analysis could read, 100% were flagged — zero
scored clean.** Mean score 145, median 125. The most-firing rules were
`PACKED_PAYLOAD` (74%), `BOOT_PERSISTENCE_RECEIVER` (72%),
`THROWAWAY_TLD_ENDPOINTS` (59%) and `EXPORTED_SURFACE_WIDE` (54%).

The honest caveat is the 81 unreadable samples (67.5%). Recent malware —
Konfety is the documented example — deliberately corrupts ZIP structures to
break static parsers. Those samples defeat *static* analysis by design; the
architecture's answer to them is the runtime layer (memory scanning,
behavioural monitoring), which this measurement does not exercise. The claim
is therefore precisely: **100% detection on statically-analysable real
malware**, not "100% of all malware".

## Zero-day model, now fitted on real data

`FeatureDumpTest` exported the classifier's 18 evidence features for every
readable sample in both corpora (99 rows: 39 malware, 60 benign), and
`train_zeroday_model.py` fit the logistic model on them, exporting a new
`zeroday.tflite` verified numerically equal to the on-device Kotlin model.
The shipped asset is no longer only the expert prior.

Results, stated two ways because they mean different things:

| Metric | In-sample (fit data) | 5-fold cross-validated |
|--------|----------------------|------------------------|
| Overall accuracy | 84.8% | 80.8% |
| Malware recall | 87.2% | 76.9% |
| Benign accepted | 83.3% | 83.3% |

The cross-validated column is the honest generalisation estimate: on unseen
apps from these sources, expect roughly 80% accuracy with a ~17% benign
false-positive rate. It is produced by `train_zeroday_model.py` itself
(a stratified 5-fold pass that refits from the prior on each fold and scores the
held-out samples), so the number above is reproducible, not quoted from
throwaway code. The in-sample column shows the pipeline fits, not that the model
is good. Ninety-nine samples is a small corpus; the model is a working second
opinion whose weights are now data-derived, and re-running the pipeline on a
larger corpus improves it without code changes. The rule engine remains the
primary detector; the ML score can raise a verdict, never lower one.

**One honesty caveat on "data-derived".** Three features are device-only —
`reputation_flag`, `installer_unknown`, and the signer-history half of
`signer_anomaly` — and the offline dump leaves them at their defaults rather
than inventing them, so they are constant across the whole corpus. A constant
column has no gradient, so its weight ships at the **expert prior**, not fitted
from data. `reputation_flag` (prior weight 2.6) is the largest weight in the
model, so this matters: on-device those features still fire and still count, but
their weights were chosen by hand, not learned. `train_zeroday_model.py` now
prints exactly which weights stayed at the prior for this reason. Everything
that varies in the corpus — packing, taint, permissions (now including
accessibility services, which the dump previously missed), entropy, and the
rest — is genuinely data-derived.

## MH-1M permissions dataset: attempted, rejected on evidence

We also attempted a second, permissions-only model trained on MH-1M
(Malware-Hunter/MH-1M: 1,340,515 VirusTotal-labelled apps, 2012–2023). The
packaged permissions subset downloaded and trained cleanly — and produced a
coin-flip model (test accuracy 0.4999, val AUC ~0.50).

Diagnosis rather than blame-shifting, because the number demanded it:

- The archive's `sha256` array is correctly aligned with its metadata
  row-for-row, and the labels are genuine (CLASS=1 apps average 17.4
  VirusTotal malicious verdicts vs 0.15 for benign).
- But the maximum per-feature class-mean difference across all 166 permission
  features is **0.009** — statistically zero — even against the independent
  `VT_SCANNERS_MALICIOUS` label. Malware in this dataset requests
  `send_sms`-style permissions at the same rate as benign apps, which is not
  true of reality.

Conclusion: the feature matrix in this packaged subset is decoupled from the
samples it claims to describe (a packaging defect upstream). The trained
artefact is kept in `ml/models/mh1m-permissions/` for reference but must not
ship. If a permissions model is wanted, the correct move is to re-derive
features from the raw MH-1M feature files on Harvard Dataverse and re-run the
same class-mean check before training.

## Reproduce

```powershell
# Corpora (needs a MalwareBazaar Auth-Key; folder on a Defender exclusion)
backend/.venv/Scripts/python.exe ml/download_samples.py --key <KEY> --count 120 --out ml/samples/malware
backend/.venv/Scripts/python.exe ml/download_benign_fdroid.py --count 60 --out ml/samples/benign

# Detection-rate measurement
cd android-app; cmd /c run_corpus.bat

# Feature export (append-safe; one CSV for both corpora)
cmd /c run_feature_dump.bat

# Fit the zero-day model and export android-app/app/src/main/assets/zeroday.tflite
cd ..; backend/.venv/Scripts/python.exe ml/train_zeroday_model.py
```
