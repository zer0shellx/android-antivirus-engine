package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the taint model over synthetic instruction streams.
 *
 * The model is tested here at the decoded-instruction level, which is where its
 * logic lives; that a real DEX decodes into these instructions is proven
 * separately in [TaintDexIntegrationTest]. Keeping the two apart means a taint
 * bug and a decoder bug never hide behind one another.
 *
 * The method refs use the descriptor shape the analyzer matches against:
 * `Lowner;->name`.
 */
class TaintAnalyzerTest {

    // Source and sink refs the analyzer recognises.
    private val GET_IMEI = "Landroid/telephony/TelephonyManager;->getImei"
    private val GET_LOCATION = "Landroid/location/LocationManager;->getLastKnownLocation"
    private val QUERY = "Landroid/content/ContentResolver;->query"
    private val URL_INIT = "Ljava/net/URL;-><init>"
    private val OPEN_CONN = "Ljava/net/URL;->openConnection"
    private val SEND_SMS = "Landroid/telephony/SmsManager;->sendTextMessage"
    private val APPEND = "Ljava/lang/StringBuilder;->append"
    private val TOSTRING = "Ljava/lang/StringBuilder;->toString"
    private val LOG = "Landroid/util/Log;->d"

    private fun method(
        vararg insns: DexInsn,
        registers: Int = 8,
        params: Int = 0,
        ref: String = "Lapp/A;->m"
    ) = DexMethod(ref, registers, params, insns.toList())

    private fun flows(vararg insns: DexInsn): List<TaintFlow> =
        TaintAnalyzer.analyzeMethods(listOf(method(*insns))).flows

    private fun invoke(ref: String, vararg args: Int, static: Boolean = false) =
        DexInsn.Invoke(ref, args, static)

    // ---- the direct flow ---------------------------------------------------

    @Test
    fun `device id straight into a network call is a flow`() {
        // getImei() -> v0, then new URL(v0): the identifier reaches the sink in
        // the same method, by register, with nothing in between.
        val result = flows(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            invoke(URL_INIT, 2, 0)
        )

        assertEquals(1, result.size)
        assertEquals("device-id", result[0].source)
        assertEquals("network", result[0].sink)
    }

    @Test
    fun `location into a network call is a flow`() {
        val result = flows(
            invoke(GET_LOCATION, 1, 2),
            DexInsn.MoveResult(0),
            invoke(OPEN_CONN, 0)
        )

        assertTrue(result.any { it.source == "location" && it.sink == "network" })
    }

    // ---- the laundered flow ------------------------------------------------

    @Test
    fun `taint survives a StringBuilder append and toString`() {
        // getImei() -> v0; sb.append(v0) taints sb (v1); sb.toString() -> v2
        // carries it; new URL(v2). This append/toString chain is how real
        // exfiltration formats the value, so the model has to follow it.
        val result = flows(
            invoke(GET_IMEI, 3),
            DexInsn.MoveResult(0),          // v0 = imei
            invoke(APPEND, 1, 0),           // v1.append(v0) -> taints receiver v1
            DexInsn.MoveResult(1),          // v1 = builder (still tainted)
            invoke(TOSTRING, 1),            // v1.toString()
            DexInsn.MoveResult(2),          // v2 = tainted string
            invoke(URL_INIT, 4, 2)          // new URL(v2)
        )

        assertTrue(result.any { it.source == "device-id" && it.sink == "network" })
    }

    @Test
    fun `taint copies through a move`() {
        val result = flows(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            DexInsn.Move(dest = 5, src = 0), // v5 = v0
            invoke(OPEN_CONN, 5)
        )

        assertTrue(result.any { it.sink == "network" })
    }

    // ---- what must NOT be a flow -------------------------------------------

    @Test
    fun `a source with no sink is not a flow`() {
        // Reading the IMEI is not exfiltration. The overwhelming majority of
        // apps that touch it never send it anywhere.
        val result = flows(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0)
        )

        assertTrue(result.isEmpty())
    }

    @Test
    fun `a sink with untainted data is not a flow`() {
        // A network call carrying a constant string is just networking.
        val result = flows(
            DexInsn.Clobber(0),        // v0 = const
            invoke(URL_INIT, 1, 0)
        )

        assertTrue(result.isEmpty())
    }

    @Test
    fun `a constant overwriting the value clears the taint`() {
        val result = flows(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            DexInsn.Clobber(0),        // v0 reassigned to a constant
            invoke(OPEN_CONN, 0)
        )

        assertTrue("clobbered taint still reached the sink", result.isEmpty())
    }

    @Test
    fun `logging the identifier is not treated as exfiltration`() {
        // Log.d is not a sink. It is noisy, it is usually benign, and stripping
        // debug logging is a build step -- so a value reaching it is deliberately
        // not a flow.
        val result = flows(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            invoke(LOG, 2, 0)
        )

        assertTrue(result.isEmpty())
    }

    @Test
    fun `unrelated reads and sends in separate methods do not invent a flow`() {
        // A method that only reads the IMEI and a method that only opens a
        // connection to a constant, with no data passed between them, is not a
        // leak. The interprocedural analysis must not manufacture one.
        val reader = method(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            ref = "Lapp/A;->read"
        )
        val sender = method(
            DexInsn.Clobber(0),
            invoke(OPEN_CONN, 0),
            ref = "Lapp/A;->send"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(reader, sender)).flows

        assertTrue(result.isEmpty())
    }

    // ---- interprocedural: the leak crosses methods -------------------------

    @Test
    fun `a leak through a sink helper is followed across the call`() {
        // caller: imei = getImei(); leak(imei)
        // leak(p0): new URL(p0)   -- p0 is param 0, in the last register
        val caller = method(
            invoke(GET_IMEI, 3),
            DexInsn.MoveResult(0),        // v0 = imei
            invoke("Lapp/A;->leak", 0),   // leak(v0)  -- calls the app's own method
            registers = 4,
            ref = "Lapp/A;->caller"
        )
        // leak has 1 parameter; with registers=2 the param sits in v1.
        val leak = method(
            invoke(URL_INIT, 0, 1),       // new URL(p0)   (v1 is the parameter)
            registers = 2,
            params = 1,
            ref = "Lapp/A;->leak"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(caller, leak)).flows

        assertTrue(
            "leak through a helper was not followed: $result",
            result.any { it.source == "device-id" && it.sink == "network" }
        )
    }

    @Test
    fun `a leak through a source helper is followed across the call`() {
        // caller: id = readId(); new URL(id)
        // readId(): return getImei()
        val caller = method(
            invoke("Lapp/A;->readId"),    // id = readId()
            DexInsn.MoveResult(0),
            invoke(OPEN_CONN, 0),         // openConnection(id)
            registers = 4,
            ref = "Lapp/A;->caller"
        )
        val readId = method(
            invoke(GET_IMEI, 0),
            DexInsn.MoveResult(0),
            DexInsn.Return(0),            // returns the imei
            registers = 2,
            ref = "Lapp/A;->readId"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(caller, readId)).flows

        assertTrue(
            "source helper's return taint not tracked: $result",
            result.any { it.source == "device-id" && it.sink == "network" }
        )
    }

    @Test
    fun `a leak laundered through a chain of helpers is followed`() {
        // caller: send(wrap(readId()))    -- three hops, source in one, sink in
        // another, a pass-through in the middle.
        val caller = method(
            invoke("Lapp/A;->readId"),
            DexInsn.MoveResult(0),
            invoke("Lapp/A;->wrap", 0),   // wrap(id) -> passes it through
            DexInsn.MoveResult(1),
            invoke("Lapp/A;->send", 1),   // send(wrapped)
            registers = 4,
            ref = "Lapp/A;->caller"
        )
        val readId = method(
            invoke(GET_IMEI, 0),
            DexInsn.MoveResult(0),
            DexInsn.Return(0),
            registers = 2,
            ref = "Lapp/A;->readId"
        )
        val wrap = method(
            DexInsn.Return(1),            // returns its parameter unchanged
            registers = 2,
            params = 1,
            ref = "Lapp/A;->wrap"
        )
        val send = method(
            invoke(OPEN_CONN, 1),         // opens a connection with the parameter
            registers = 2,
            params = 1,
            ref = "Lapp/A;->send"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(caller, readId, wrap, send)).flows

        assertTrue(
            "multi-hop leak not followed: $result",
            result.any { it.source == "device-id" && it.sink == "network" }
        )
    }

    @Test
    fun `a helper that drops its parameter does not carry taint`() {
        // sink helper that ignores its argument and sends a constant: passing it
        // tainted data is not a leak, and the summary must reflect that.
        val caller = method(
            invoke(GET_IMEI, 3),
            DexInsn.MoveResult(0),
            invoke("Lapp/A;->ignore", 0),
            registers = 4,
            ref = "Lapp/A;->caller"
        )
        val ignore = method(
            DexInsn.Clobber(1),           // overwrites the parameter register
            invoke(OPEN_CONN, 1),         // sends the constant, not the param
            registers = 2,
            params = 1,
            ref = "Lapp/A;->ignore"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(caller, ignore)).flows

        assertTrue("a dropped parameter must not leak: $result", result.isEmpty())
    }

    // ---- SMS exfiltration --------------------------------------------------

    @Test
    fun `any tainted data reaching sendTextMessage is a flow`() {
        val result = flows(
            invoke(QUERY, 1, 2, 3, 4, 5),   // ContentResolver.query(...)
            DexInsn.MoveResult(0),
            invoke(SEND_SMS, 6, 7, 0, 1, 2) // sendTextMessage(..., body=v0, ...)
        )

        assertTrue(result.any { it.source == "contacts" && it.sink == "sms" })
    }

    // ---- reporting ---------------------------------------------------------

    @Test
    fun `the flow names the method it was found in`() {
        val m = method(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            invoke(OPEN_CONN, 0),
            ref = "Lcom/evil/Tracker;->beacon"
        )

        val result = TaintAnalyzer.analyzeMethods(listOf(m)).flows

        assertEquals("Lcom/evil/Tracker;->beacon", result.single().method)
    }

    @Test
    fun `duplicate flows are collapsed`() {
        // The same source-sink pair found twice in one method is one finding, not
        // two: the analyst learns nothing from the repeat.
        val m = method(
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            invoke(OPEN_CONN, 0),
            invoke(GET_IMEI, 1),
            DexInsn.MoveResult(0),
            invoke(OPEN_CONN, 0)
        )

        assertEquals(1, TaintAnalyzer.analyzeMethods(listOf(m)).flows.size)
    }

    // ---- evidence merging (split sets) -------------------------------------

    @Test
    fun `merging keeps flows from both apks`() {
        val a = TaintEvidence(true, listOf(TaintFlow("device-id", "network", "Lx;->a")))
        val b = TaintEvidence(true, listOf(TaintFlow("contacts", "sms", "Ly;->b")))

        val merged = a + b

        assertEquals(2, merged.flows.size)
        assertTrue(merged.hasFlow("device-id", "network"))
        assertTrue(merged.hasFlow("contacts", "sms"))
    }

    @Test
    fun `merging with an unwalked result keeps what was found`() {
        val real = TaintEvidence(true, listOf(TaintFlow("device-id", "network", null)))

        assertEquals(real, real + TaintEvidence.NONE)
        assertEquals(real, TaintEvidence.NONE + real)
    }

    // ---- a taint flow fires its rule ---------------------------------------

    @Test
    fun `a device-id-to-network flow fires its rule`() {
        val evidence = ScanEvidence(
            taint = TaintEvidence(true, listOf(TaintFlow("device-id", "network", "Lx;->a"))),
            deepComplete = true
        )
        val rule = Rule(
            id = "T", name = "n", category = "spyware", severity = "high",
            score = 45, description = "d",
            taintSourceAny = listOf("device-id"), taintSink = "network"
        )

        val hits = RuleEngine.evaluate(evidence, listOf(rule))

        assertEquals(1, hits.size)
        assertTrue(hits[0].matchedStrings.any { it.contains("device-id -> network") })
    }

    @Test
    fun `a rule does not fire on a flow to a different sink`() {
        val evidence = ScanEvidence(
            taint = TaintEvidence(true, listOf(TaintFlow("device-id", "sms", "Lx;->a"))),
            deepComplete = true
        )
        val rule = Rule(
            id = "T", name = "n", category = "spyware", severity = "high",
            score = 45, description = "d",
            taintSourceAny = listOf("device-id"), taintSink = "network"
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }

    @Test
    fun `a taint rule cannot fire on an unwalked dex`() {
        // TaintEvidence.NONE is "we did not decode any code", which must never
        // read as "no exfiltration found".
        val evidence = ScanEvidence(taint = TaintEvidence.NONE, deepComplete = true)
        val rule = Rule(
            id = "T", name = "n", category = "spyware", severity = "high",
            score = 45, description = "d", taintSink = "sms"
        )

        assertTrue(RuleEngine.evaluate(evidence, listOf(rule)).isEmpty())
    }
}
