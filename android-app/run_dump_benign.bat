@echo off
gradlew.bat testDebugUnitTest --tests "*FeatureDumpTest*" -Davengine.corpus=C:/Users/HP/Desktop/AVEngine/ml/samples/benign -Davengine.corpus.label=benign -Davengine.features.out=C:/Users/HP/Desktop/AVEngine/ml/features.csv --console=plain
