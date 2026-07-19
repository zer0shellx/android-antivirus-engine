package com.sentinel.antivirus.data.deep

/**
 * Indicators of compromise recovered from an APK's strings.
 *
 * These are the network and filesystem endpoints an app has baked into its
 * code. On their own they are neutral — every app talks to a server — but they
 * are the most *actionable* evidence a static scan produces: a domain can be
 * checked against a blocklist, shared with an analyst, or matched across
 * samples to link an app to a malware family.
 *
 * Facts only. Judging them belongs to [RuleEngine].
 */
data class IocEvidence(
    val urls: Set<String> = emptySet(),
    /** Hosts, lowercased, extracted from URLs and bare domain literals. */
    val domains: Set<String> = emptySet(),
    /** Routable IPv4 literals. Private and reserved ranges are excluded. */
    val ipAddresses: Set<String> = emptySet(),
    /** Absolute filesystem paths that matter on Android. */
    val filePaths: Set<String> = emptySet(),
    /** Bitcoin / Ethereum / Monero addresses. Ransomware and clipper wallets. */
    val cryptoAddresses: Set<String> = emptySet(),
    /** Domains whose TLD is disproportionately abused for throwaway C2. */
    val suspiciousTlds: Set<String> = emptySet(),
    /** URLs served over plain HTTP — readable and modifiable in transit. */
    val cleartextUrls: Set<String> = emptySet()
) {
    val total: Int
        get() = urls.size + domains.size + ipAddresses.size +
            filePaths.size + cryptoAddresses.size

    val isEmpty: Boolean get() = total == 0

    companion object {
        val NONE = IocEvidence()
    }
}

/**
 * Pulls structured indicators out of the raw strings a DEX walk produced.
 *
 * The value here is *validation*, not pattern matching. A regex for "something
 * with dots in it" matches `java.lang.String`, `1.2.3`, and every class name in
 * the app — so a naive extractor buries the three real domains under two
 * thousand false ones. Every candidate below is therefore checked against what
 * the thing actually has to look like: a TLD that exists, octets within range,
 * a base58 alphabet.
 *
 * Deliberately conservative: a missed indicator costs a little evidence, while
 * a flood of junk makes the whole list unusable and trains an analyst to ignore
 * it.
 */
object IocExtractor {

    /** Bound the output: a packed app can carry tens of thousands of strings. */
    private const val MAX_PER_CATEGORY = 200

    private val URL = Regex("""\bhttps?://[^\s"'<>\\^`{|}]{4,2000}""", RegexOption.IGNORE_CASE)

    /**
     * A bare host: labels, a dot, then a plausible TLD. Validated further below.
     *
     * The label count is bounded at 12, and that bound is load-bearing rather
     * than tidiness. Java implements a repeated group by recursing once per
     * iteration, so an unbounded `+` here let a string of a few thousand
     * dot-separated labels — `a.a.a.a...`, which costs an attacker nothing to
     * put in a DEX — exhaust the stack and take the scan down with a
     * StackOverflowError. No amount of rewriting the pattern avoids that; the
     * repetition itself has to be capped.
     *
     * Twelve is far past anything real. DNS permits 127 labels, and hosts in the
     * wild use three or four.
     */
    private val DOMAIN = Regex(
        """\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,12}[a-z]{2,24})\b""",
        RegexOption.IGNORE_CASE
    )

    private val IPV4 = Regex("""\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b""")

    /** Absolute paths that mean something on Android. */
    private val FILE_PATH = Regex(
        """\B(/(?:system|data|sdcard|storage|proc|dev|vendor|mnt|cache|tmp)(?:/[\w.\-@+]{1,64}){0,12})\b"""
    )

    private val BITCOIN = Regex("""\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,62})\b""")
    private val ETHEREUM = Regex("""\b0x[a-fA-F0-9]{40}\b""")
    private val MONERO = Regex("""\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b""")

    /**
     * TLDs that are free or near-free to register, and consequently dominate
     * throwaway command-and-control infrastructure. Not proof of anything —
     * legitimate sites use them too — which is why this only ever contributes
     * to a rule alongside other evidence.
     */
    private val SUSPICIOUS_TLDS = setOf(
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
        "country", "work", "loan", "download", "review", "kim", "party", "gdn"
    )

    /**
     * Package namespaces and file suffixes that look like hosts to a regex.
     * Without this, `androidx.core`, `com.google.gson` and `layout.xml` all read
     * as domains and swamp the real ones.
     */
    private val NON_DOMAIN_PREFIXES = listOf(
        "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
        "com.android.", "com.google.android.", "dalvik.", "sun.", "org.w3c.",
        "org.xml.", "org.json.", "org.intellij.", "org.jetbrains."
    )
    private val NON_DOMAIN_SUFFIXES = listOf(
        ".xml", ".json", ".java", ".kt", ".so", ".dex", ".png", ".jpg", ".jpeg",
        ".gif", ".webp", ".ttf", ".otf", ".css", ".js", ".txt", ".pro", ".properties",
        ".apk", ".jar", ".zip", ".class", ".smali", ".html", ".htm", ".md", ".yml"
    )

    /**
     * A minimal real-TLD allowlist. Checking membership rather than "looks like
     * letters" is what stops `MainActivity.onCreate` being reported as a domain
     * in the `.oncreate` TLD.
     */
    private val KNOWN_TLDS = setOf(
        "com", "net", "org", "io", "co", "info", "biz", "app", "dev", "me",
        "ru", "cn", "de", "uk", "fr", "jp", "br", "in", "it", "nl", "pl", "es",
        "se", "no", "fi", "dk", "cz", "gr", "pt", "tr", "ua", "ir", "kr", "au",
        "ca", "mx", "ch", "at", "be", "il", "hk", "tw", "sg", "za", "vn", "th",
        "id", "ph", "my", "pk", "eg", "sa", "ae", "ng", "ke", "cloud", "site",
        "online", "store", "tech", "space", "website", "live", "life", "world",
        "email", "network", "digital", "agency", "solutions", "services", "pw",
        "cc", "tv", "ws", "su", "us", "eu", "asia", "mobi", "name", "pro", "int"
    ) + SUSPICIOUS_TLDS

    fun extract(strings: Collection<String>): IocEvidence {
        if (strings.isEmpty()) return IocEvidence.NONE

        val urls = LinkedHashSet<String>()
        val domains = LinkedHashSet<String>()
        val ips = LinkedHashSet<String>()
        val paths = LinkedHashSet<String>()
        val crypto = LinkedHashSet<String>()
        val cleartext = LinkedHashSet<String>()

        for (s in strings) {
            if (s.length > 4096) continue // a blob, not an indicator

            URL.findAll(s).forEach { m ->
                val url = m.value.trimEnd('.', ',', ')', ';', '"', '\'')
                // An XML namespace is spelled like a URL and is never fetched.
                // Every Android app carries several, so counting them made
                // "talks to the network in the clear" true of the entire
                // ecosystem -- a finding that fires on everything identifies
                // nothing.
                if (isNonEndpoint(url)) return@forEach
                if (urls.size < MAX_PER_CATEGORY) urls.add(url)
                if (url.startsWith("http://", ignoreCase = true) && cleartext.size < MAX_PER_CATEGORY) {
                    cleartext.add(url)
                }
                hostOf(url)?.let { host ->
                    if (isIpv4(host)) {
                        if (isRoutableIp(host) && ips.size < MAX_PER_CATEGORY) ips.add(host)
                    } else if (isRealDomain(host) && domains.size < MAX_PER_CATEGORY) {
                        domains.add(host)
                    }
                }
            }

            // Bare hosts, i.e. not part of a URL we already captured.
            DOMAIN.findAll(s).forEach { m ->
                val candidate = m.groupValues[1].lowercase()
                if (isRealDomain(candidate) && domains.size < MAX_PER_CATEGORY) domains.add(candidate)
            }

            IPV4.findAll(s).forEach { m ->
                val ip = m.value
                if (isRoutableIp(ip) && !looksLikeVersion(s, m.range) && ips.size < MAX_PER_CATEGORY) {
                    ips.add(ip)
                }
            }

            FILE_PATH.findAll(s).forEach { m ->
                if (paths.size < MAX_PER_CATEGORY) paths.add(m.groupValues[1])
            }

            if (crypto.size < MAX_PER_CATEGORY) {
                // Checked, not just shaped. "Looks like base58" describes a lot
                // of ordinary identifiers -- obfuscated class names, resource
                // hashes, session tokens -- and reporting one as a ransom wallet
                // is a serious accusation to get wrong.
                BITCOIN.findAll(s).forEach { if (isValidBase58Check(it.value)) crypto.add(it.value) }
                ETHEREUM.findAll(s).forEach { crypto.add(it.value) }
                MONERO.findAll(s).forEach { if (isValidBase58Check(it.value)) crypto.add(it.value) }
            }
        }

        return IocEvidence(
            urls = urls,
            domains = domains,
            ipAddresses = ips,
            filePaths = paths,
            cryptoAddresses = crypto,
            suspiciousTlds = domains.filterTo(LinkedHashSet()) { tldOf(it) in SUSPICIOUS_TLDS },
            cleartextUrls = cleartext
        )
    }

    private const val BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    /**
     * True when [candidate] carries a valid Base58Check checksum.
     *
     * Bitcoin and Monero addresses end in four bytes of double-SHA256 over the
     * rest, precisely so a typo cannot be mistaken for a real address. That same
     * check tells a genuine address from a string that merely happens to use the
     * same alphabet — the corpus run reported `1r7Y4hRSo4F1Esrbw5SdK9GHD3Q` as an
     * embedded wallet, which is not an address at all, just 27 characters that
     * pass a shape test.
     *
     * Bech32 (`bc1...`) uses a different checksum and is left to the pattern
     * alone; its prefix and length are already specific enough to be rare by
     * accident.
     */
    private fun isValidBase58Check(candidate: String): Boolean {
        if (candidate.startsWith("bc1")) return true
        if (candidate.length < 26) return false

        // Base58 -> big-endian bytes, by repeated multiply-and-add.
        val bytes = ArrayList<Int>(candidate.length)
        for (ch in candidate) {
            var carry = BASE58.indexOf(ch)
            if (carry < 0) return false
            for (i in bytes.indices.reversed()) {
                carry += bytes[i] * 58
                bytes[i] = carry and 0xFF
                carry = carry shr 8
            }
            while (carry > 0) {
                bytes.add(0, carry and 0xFF)
                carry = carry shr 8
            }
        }
        // Each leading '1' encodes a leading zero byte.
        for (ch in candidate) {
            if (ch != '1') break
            bytes.add(0, 0)
        }
        if (bytes.size < 5) return false

        val payload = ByteArray(bytes.size - 4) { bytes[it].toByte() }
        val expected = ByteArray(4) { bytes[bytes.size - 4 + it].toByte() }
        return try {
            val sha = java.security.MessageDigest.getInstance("SHA-256")
            val digest = sha.digest(sha.digest(payload))
            digest.copyOf(4).contentEquals(expected)
        } catch (_: Exception) {
            // No SHA-256 means we cannot verify, and an unverified accusation of
            // holding a ransom wallet is not one worth making.
            false
        }
    }

    /**
     * Hosts that appear in URLs no app ever connects to.
     *
     * These are XML namespace identifiers, schema declarations and licence
     * links. They are spelled `http://...` because that is how namespaces are
     * written, not because anything is fetched -- `xmlns:app` resolves to a
     * name, not an address. They are in essentially every APK built with the
     * Android toolchain.
     */
    private val NON_ENDPOINT_HOSTS = setOf(
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "schemas.xmlsoap.org",
        "java.sun.com",
        "xml.apache.org",
        "www.apache.org",
        "apache.org",
        "purl.org",
        "xmlpull.org",
        "www.xmlpull.org",
        "relaxng.org",
        "docbook.org",
        "ns.adobe.com",
        "iptc.org",
        "www.inkscape.org",
        "sodipodi.sourceforge.net",
        "creativecommons.org",
        "www.opengis.net",
        "json-schema.org"
    )

    /** True when this URL is a namespace or schema rather than an endpoint. */
    private fun isNonEndpoint(url: String): Boolean {
        val host = hostOf(url) ?: return false
        return host in NON_ENDPOINT_HOSTS
    }

    /** Host portion of a URL, without scheme, credentials, port or path. */
    fun hostOf(url: String): String? {
        val afterScheme = url.substringAfter("://", "")
        if (afterScheme.isEmpty()) return null
        return afterScheme
            .substringBefore('/')
            .substringBefore('?')
            .substringAfterLast('@')   // strip user:pass@
            .substringBefore(':')      // strip port
            .lowercase()
            .takeIf { it.isNotEmpty() }
    }

    private fun tldOf(domain: String): String = domain.substringAfterLast('.', "")

    /**
     * True when this looks like a host rather than a class name or filename.
     *
     * The TLD check does the heavy lifting: without it, every dotted identifier
     * in the app is a "domain", and the useful indicators drown.
     */
    fun isRealDomain(candidate: String): Boolean {
        val d = candidate.lowercase()
        if (d.length < 4 || d.length > 253) return false
        if (!d.contains('.')) return false
        if (d.startsWith('.') || d.endsWith('.') || d.contains("..")) return false
        if (NON_DOMAIN_PREFIXES.any { d.startsWith(it) }) return false
        if (NON_DOMAIN_SUFFIXES.any { d.endsWith(it) }) return false
        // Namespace hosts reach here as bare text too, not only inside a URL.
        if (d in NON_ENDPOINT_HOSTS) return false
        if (isIpv4(d)) return false
        return tldOf(d) in KNOWN_TLDS
    }

    /** Words that mark the surrounding text as a version rather than an address. */
    private val VERSION_WORDS = listOf(
        "version", "build", "sdk", "release", "revision", "ver.", "v.", "changelog"
    )

    /**
     * True when a four-part number is a version string rather than an address.
     *
     * `1.2.3.4` is simultaneously a valid IPv4 address and an entirely ordinary
     * version number, and nothing in the digits themselves separates them — so
     * this reads the surrounding text instead:
     *
     *  - a version word nearby (`version 2.0.1.5`, `build 1.0.0.3`)
     *  - glued to a token by `/`, `-` or `_` (`okhttp/3.12.0`, `lib-1.2.3.4`)
     *  - preceded by a letter (`v1.2.3.4`)
     *
     * Conservative on purpose. Reporting a library version as command-and-control
     * infrastructure is the kind of false positive that teaches an analyst to
     * stop reading the indicator list.
     */
    fun looksLikeVersion(source: String, range: IntRange): Boolean {
        val lower = source.lowercase()
        if (VERSION_WORDS.any { lower.contains(it) }) return true

        val before = source.getOrNull(range.first - 1)
        if (before != null && (before.isLetter() || before == '/' || before == '-' || before == '_')) {
            return true
        }
        // A trailing '-' or another dot means the number continues, so the
        // four octets we matched were only part of a longer token.
        val after = source.getOrNull(range.last + 1)
        return after != null && (after == '-' || after == '_')
    }

    fun isIpv4(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && p.toInt() <= 255 }
    }

    /**
     * True for an address that could actually reach the internet.
     *
     * Version numbers (`1.2.3.4` in a library string) and loopback/private
     * ranges are not indicators — reporting `127.0.0.1` as C2 infrastructure
     * would be noise.
     */
    fun isRoutableIp(ip: String): Boolean {
        if (!isIpv4(ip)) return false
        val o = ip.split('.').map { it.toInt() }
        return when {
            o[0] == 0 || o[0] == 127 || o[0] >= 224 -> false          // this-network, loopback, multicast/reserved
            o[0] == 10 -> false                                       // private
            o[0] == 172 && o[1] in 16..31 -> false                    // private
            o[0] == 192 && o[1] == 168 -> false                       // private
            o[0] == 169 && o[1] == 254 -> false                       // link-local
            o[0] == 100 && o[1] in 64..127 -> false                   // carrier-grade NAT
            o[0] == 192 && o[1] == 0 && o[2] == 2 -> false            // documentation
            else -> true
        }
    }
}
