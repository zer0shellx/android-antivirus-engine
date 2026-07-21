@echo off
REM Dump feature vectors for both corpora into one CSV (rows append).
gradlew.bat testDebugUnitTest --tests "*FeatureDumpTest*" -Davengine.corpus=C:/Users/HP/Desktop/AVEngine/ml/samples/malware -Davengine.corpus.label=malware -Davengine.features.out=C:/Users/HP/Desktop/AVEngine/ml/features.csv --console=plain || exit /b 1
gradlew.bat testDebugUnitTest --tests "*FeatureDumpTest*" -Davengine.corpus=C:/Users/HP/Desktop/AVEngine/ml/samples/benign -Davengine.corpus.label=benign -Davengine.features.out=C:/Users/HP/Desktop/AVEngine/ml/features.csv --console=plain || exit /b 1
