package com.sentinel.antivirus.data.deep

import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * Measures the engine against a directory of real APKs.
 *
 * Skipped unless a corpus is pointed at explicitly:
 *
 *     gradle testDebugUnitTest --tests '*CorpusEvaluationTest*' \
 *         -Davengine.corpus=/path/to/apks \
 *         -Davengine.corpus.label=clean
 *
 * This exists because the accuracy claims in the brief cannot be made from unit
 * tests. A rule that fires on a hand-built fixture proves the rule parses, not
 * that it is right about real software — and the number that decides whether
 * this engine is usable is how often it accuses an app that has done nothing.
 *
 * A clean corpus is obtainable today: every APK on a normal device is one, and
 * `adb shell pm path` will list them. That measures the false-positive rate,
 * which is the half of the question that does not need malware. Detection rate
 * needs a controlled malicious corpus and is deliberately not estimated here —
 * a number invented from fixtures would be worse than no number, because it
 * would be quoted.
 *
 * Nothing here asserts a threshold. It reports, and a human decides whether the
 * distribution is acceptable; a pass/fail gate on a corpus nobody in CI has
 * would only ever be noise.
 */
class CorpusEvaluationTest {

    private val corpusPath: String? = System.getProperty("avengine.corpus")
    private val label: String = System.getProperty("avengine.corpus.label") ?: "unlabelled"

    /** Print every rule that fired and the evidence that fired it. */
    private val verbose: Boolean = System.getProperty("avengine.corpus.verbose") != null

    /** Rules read straight from the generated bundle: no Context on the JVM. */
    private fun rules(): List<Rule> {
        val json = File("src/main/assets/heuristics.json").readText()
        val arr = JSONObject(json).getJSONArray("rules")
        return buildList {
            for (i in 0 until arr.length()) {
                RuleDb.parse("""{"version":0,"rules":[${arr.getJSONObject(i)}]}""")
                    ?.rules?.firstOrNull()?.let(::add)
            }
        }
    }

    @Test
    fun `measure the engine against a corpus`() {
        assumeTrue(
            "No corpus supplied; pass -Davengine.corpus=<dir> to run this.",
            corpusPath != null
        )
        val dir = File(corpusPath!!)
        assumeTrue("Corpus directory not found: $corpusPath", dir.isDirectory)

        val apks = dir.walkTopDown().filter { it.isFile && it.extension.lowercase() == "apk" }.toList()
        assumeTrue("No .apk files under $corpusPath", apks.isNotEmpty())

        val ruleSet = rules()
        val scores = mutableListOf<Int>()
        val firedBy = HashMap<String, Int>()
        var unreadable = 0
        var highRisk = 0
        var suspicious = 0
        val worst = mutableListOf<Pair<String, Int>>()

        for (apk in apks) {
            val deep = ApkInspector.inspect(apk)
            if (!deep.complete && !deep.codeless) {
                unreadable++
                continue
            }

            val evidence = ScanEvidence(
                strings = deep.strings,
                apiCalls = deep.apiCalls,
                certificate = deep.certificate,
                ioc = deep.ioc,
                components = deep.components,
                native = deep.native,
                evasion = deep.evasion,
                nativeLibCount = deep.nativeLibs.size,
                maxEntropy = deep.maxEntropy,
                deepComplete = true
            )

            val hits = RuleEngine.evaluate(evidence, ruleSet)
            val score = hits.sumOf { it.rule.score }

            // Why a rule fired matters more than that it did. Without the
            // matched strings a false positive is just a number, and the only
            // way to judge one is to see the evidence that produced it.
            if (verbose && hits.isNotEmpty()) {
                println("\n--- ${apk.name}  (score $score) ---")
                hits.sortedByDescending { it.rule.score }.forEach { hit ->
                    println("  %-38s %3d  %s".format(
                        hit.rule.id, hit.rule.score,
                        hit.matchedStrings.joinToString(", ") { it.take(60) }
                    ))
                }
            }
            scores += score
            hits.forEach { firedBy.merge(it.rule.id, 1, Int::plus) }

            when {
                score >= 70 -> { highRisk++; worst += apk.name to score }
                score >= 30 -> { suspicious++; worst += apk.name to score }
            }
        }

        val analysed = scores.size
        println(buildString {
            appendLine()
            appendLine("=== corpus: $label ===")
            appendLine("files found      : ${apks.size}")
            appendLine("analysed         : $analysed")
            appendLine("unreadable       : $unreadable")
            if (analysed > 0) {
                appendLine("mean score       : ${"%.1f".format(scores.average())}")
                appendLine("median score     : ${scores.sorted()[analysed / 2]}")
                appendLine("max score        : ${scores.max()}")
                appendLine()
                // On a clean corpus these two counts are the false-positive rate.
                // On a malicious one they are the detection rate. The engine does
                // not know which it was handed, so both are reported plainly and
                // the label the operator passed is echoed back.
                appendLine("HIGH_RISK (>=70) : $highRisk  (${pct(highRisk, analysed)})")
                appendLine("SUSPICIOUS (>=30): $suspicious  (${pct(suspicious, analysed)})")
                appendLine("CLEAN            : ${analysed - highRisk - suspicious}")
                appendLine()
                appendLine("rules by how often they fired:")
                firedBy.entries.sortedByDescending { it.value }.forEach { (id, n) ->
                    appendLine("  %-40s %5d  %s".format(id, n, pct(n, analysed)))
                }
                val quiet = ruleSet.map { it.id }.filterNot { it in firedBy }
                appendLine()
                // A rule that never fires across a large corpus is either dead
                // or wrong, and both are worth knowing before shipping it.
                appendLine("rules that never fired (${quiet.size}): ${quiet.joinToString(", ")}")
                if (worst.isNotEmpty()) {
                    appendLine()
                    appendLine("highest-scoring files:")
                    worst.sortedByDescending { it.second }.take(20)
                        .forEach { (name, s) -> appendLine("  %5d  %s".format(s, name)) }
                }
            }
        })
    }

    private fun pct(n: Int, total: Int): String =
        if (total == 0) "n/a" else "%.2f%%".format(100.0 * n / total)
}
