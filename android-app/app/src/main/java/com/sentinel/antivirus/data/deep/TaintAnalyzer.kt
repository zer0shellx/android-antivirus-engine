package com.sentinel.antivirus.data.deep

/**
 * A path from sensitive data to somewhere it leaves the app.
 *
 * [source] is the kind of data (a location fix, the device id, the contact
 * list); [sink] is where it went (the network, an outbound SMS). [method] is the
 * app method the flow was found inside, for the analyst who wants to look.
 */
data class TaintFlow(val source: String, val sink: String, val method: String?)

/**
 * What data-flow analysis found: sensitive values reaching an exfiltration point.
 *
 * This is the evidence every string- and reference-based check could not
 * produce. Knowing an app *can* read the device id and *can* reach the network
 * says almost nothing — half the Play Store does both. Knowing the device id
 * flows *into* a network call is the thing itself: not capability, but conduct.
 */
data class TaintEvidence(
    /** False when no DEX could be walked. Absent evidence, not a clean bill. */
    val complete: Boolean = false,
    /** Distinct source-to-sink paths found, capped for sanity. */
    val flows: List<TaintFlow> = emptyList()
) {
    fun hasFlow(source: String, sink: String): Boolean =
        flows.any { it.source == source && it.sink == sink }

    /** Any flow at all into this sink, whatever the source. */
    fun flowsTo(sink: String): Boolean = flows.any { it.sink == sink }

    operator fun plus(other: TaintEvidence): TaintEvidence {
        if (!complete) return other
        if (!other.complete) return this
        return TaintEvidence(true, (flows + other.flows).distinct().take(MAX_FLOWS))
    }

    companion object {
        val NONE = TaintEvidence()
        const val MAX_FLOWS = 40
    }
}

/**
 * Intraprocedural taint tracking over decoded DEX bytecode.
 *
 * The model is the textbook one, kept deliberately small. Each method is walked
 * once, top to bottom, carrying a taint label per register. A *source* call
 * taints whatever catches its result; a `move` copies taint; a call that
 * receives tainted input passes that taint to its result and, for instance
 * calls, to its receiver — which is what carries a value through the
 * `StringBuilder.append(id).toString()` chain that real exfiltration is built
 * from. When a tainted register turns up as an argument to a *sink* call, that
 * is a flow.
 *
 * The honesty this owes the reader is about its limits, because a data-flow
 * result reads as authoritative and this one is an approximation:
 *
 *  - **Intraprocedural only.** Flow is followed within a single method. Data
 *    laundered through a helper the app calls is not tracked across that call,
 *    so this under-reports. Interprocedural flow needs a call graph and is a far
 *    larger undertaking.
 *  - **Flow-sensitive, not path-sensitive.** Branches are ignored; a taint set
 *    on one side of an `if` is treated as live afterward. This can over-report.
 *  - **No aliasing through fields or arrays.** A value stashed in a field and
 *    read back elsewhere loses its taint.
 *
 * So a found flow is strong evidence and a clean result is not proof. That is
 * the right way round for a scanner: it is a reason to look, weighed with
 * everything else, never a conviction on its own.
 */
object TaintAnalyzer {

    /** The bound the whole scan is held to; flows past it add nothing. */
    private const val MAX_FLOWS = TaintEvidence.MAX_FLOWS

    /**
     * Data worth following, by the API that produces it.
     *
     * Matched as a substring of the resolved `Lowner;->name`, so a single needle
     * covers every overload. These are getters and queries that return something
     * private to the user or the device.
     */
    private val SOURCES: List<Pair<String, List<String>>> = listOf(
        "location" to listOf(
            "Landroid/location/Location;->getLatitude",
            "Landroid/location/Location;->getLongitude",
            "LocationManager;->getLastKnownLocation",
            "->getLastLocation"
        ),
        "device-id" to listOf(
            "TelephonyManager;->getDeviceId",
            "TelephonyManager;->getImei",
            "TelephonyManager;->getMeid",
            "TelephonyManager;->getSubscriberId",
            "TelephonyManager;->getSimSerialNumber",
            "TelephonyManager;->getLine1Number",
            "Landroid/provider/Settings\$Secure;->getString"
        ),
        "contacts" to listOf(
            "Landroid/content/ContentResolver;->query"
        ),
        "accounts" to listOf(
            "Landroid/accounts/AccountManager;->getAccounts",
            "Landroid/accounts/AccountManager;->getAccountsByType"
        ),
        "clipboard" to listOf(
            "ClipboardManager;->getPrimaryClip",
            "ClipboardManager;->getText"
        ),
        "installed-apps" to listOf(
            "PackageManager;->getInstalledPackages",
            "PackageManager;->getInstalledApplications"
        )
    )

    /**
     * Places tainted data must not go, by the API that sends it.
     *
     * Kept specific on purpose. A generic `OutputStream;->write` would fire on a
     * value written to a private file, which is not exfiltration; these are the
     * calls that put bytes on a wire or into another party's hands.
     */
    private val SINKS: List<Pair<String, List<String>>> = listOf(
        "network" to listOf(
            "Ljava/net/URL;-><init>",
            "Ljava/net/URL;->openConnection",
            "Ljava/net/URLConnection;->getOutputStream",
            "HttpURLConnection",
            "Ljava/net/Socket;->getOutputStream",
            "Lokhttp3/",
            "Lcom/squareup/okhttp/",
            "Lorg/apache/http",
            "Landroid/webkit/WebView;->loadUrl",
            "Landroid/webkit/WebView;->postUrl"
        ),
        "sms" to listOf(
            "SmsManager;->sendTextMessage",
            "SmsManager;->sendMultipartTextMessage",
            "SmsManager;->sendDataMessage"
        )
    )

    fun analyze(bytes: ByteArray): TaintEvidence {
        val methods = DexCode.methods(bytes)
        if (methods.isEmpty()) return TaintEvidence.NONE
        return analyzeMethods(methods)
    }

    /**
     * The taint pass over already-decoded methods.
     *
     * Split out from [analyze] so the model can be exercised on synthetic
     * instruction streams, without hand-assembling a DEX for every case. The
     * byte-level decoder is proven separately against real DEX bytes.
     */
    internal fun analyzeMethods(methods: List<DexMethod>): TaintEvidence {
        val flows = LinkedHashSet<TaintFlow>()
        for (method in methods) {
            trackMethod(method, flows)
            if (flows.size >= MAX_FLOWS) break
        }
        return TaintEvidence(complete = true, flows = flows.toList().take(MAX_FLOWS))
    }

    /**
     * Runs the taint model over one method, adding any flows it finds.
     *
     * Registers hold a source label or null. The label rides the data: when it
     * reaches a sink argument, the flow is named for where the data came from,
     * not merely that something tainted arrived.
     */
    private fun trackMethod(method: DexMethod, out: MutableSet<TaintFlow>) {
        val regs = method.registerCount
        if (regs <= 0 || regs > 65_536) return
        val taint = arrayOfNulls<String>(regs)
        var pending: String? = null // taint waiting for the next move-result

        for (insn in method.instructions) {
            when (insn) {
                is DexInsn.Move -> {
                    if (insn.dest in 0 until regs && insn.src in 0 until regs) {
                        taint[insn.dest] = taint[insn.src]
                    }
                }

                is DexInsn.Clobber -> {
                    if (insn.dest in 0 until regs) taint[insn.dest] = null
                }

                is DexInsn.MoveResult -> {
                    if (insn.dest in 0 until regs) taint[insn.dest] = pending
                    pending = null
                }

                is DexInsn.Invoke -> {
                    val ref = insn.methodRef
                    val taintedArg = insn.args.firstOrNull { it in 0 until regs && taint[it] != null }
                    val incoming = taintedArg?.let { taint[it] }

                    // A tainted value reaching a sink is the whole point.
                    val sink = ref?.let(::sinkOf)
                    if (sink != null && incoming != null) {
                        out.add(TaintFlow(incoming, sink, method.ref))
                        if (out.size >= MAX_FLOWS) return
                    }

                    // What this call hands back. A source starts a new taint; a
                    // call fed tainted input yields tainted output (append,
                    // valueOf, toString all pass the value through).
                    val source = ref?.let(::sourceOf)
                    pending = source ?: incoming

                    // Instance calls can mutate their receiver, so a tainted
                    // argument taints the object it was appended to. Static calls
                    // have no receiver to taint.
                    if (incoming != null && !insn.isStatic) {
                        insn.args.firstOrNull()?.let { if (it in 0 until regs) taint[it] = incoming }
                    }
                }
            }
        }
    }

    private fun sourceOf(ref: String): String? =
        SOURCES.firstOrNull { (_, needles) -> needles.any { ref.contains(it, ignoreCase = true) } }?.first

    private fun sinkOf(ref: String): String? =
        SINKS.firstOrNull { (_, needles) -> needles.any { ref.contains(it, ignoreCase = true) } }?.first
}
