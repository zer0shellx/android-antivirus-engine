@echo off
gradlew.bat testDebugUnitTest --tests "*CorpusEvaluationTest*" -Davengine.corpus=C:/Users/HP/Desktop/AVEngine/ml/samples/malware -Davengine.corpus.label=malware --console=plain
