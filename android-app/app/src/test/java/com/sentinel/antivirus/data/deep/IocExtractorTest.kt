package com.sentinel.antivirus.data.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers IOC extraction.
 *
 * The hard part is not finding indicators — it is *not* finding the thousands of
 * things that merely look like them. An APK's string table is mostly class
 * names, resource paths and version numbers, all of which a naive regex reports
 * as domains and IP addresses. So most of these tests are negative: they pin the
 * validation that keeps the output small enough to be worth reading.
 */
class IocExtractorTest {

    // ---- the noise problem -------------------------------------------------

    @Test
    fun `class names are not reported as domains`() {
        // This is the failure that makes a naive extractor useless: every dotted
        // identifier in the app looks like a host.
        val strings = setOf(
            "androidx.core.app.NotificationCompat",
            "java.lang.String",
            "kotlin.jvm.internal.Intrinsics",
            "com.google.android.gms.common",
            "android.content.pm.PackageManager",
            "dalvik.system.DexClassLoader",
            "org.json.JSONObject"
        )

        assertTrue(IocExtractor.extract(strings).domains.isEmpty())
    }

    @Test
    fun `filenames are not reported as domains`() {
        val strings = setOf(
            "activity_main.xml", "config.json", "MainActivity.java",
            "libnative.so", "classes.dex", "icon.png", "styles.css", "app.js"
        )

        assertTrue(IocExtractor.extract(strings).domains.isEmpty())
    }

    @Test
    fun `version numbers are not reported as IP addresses`() {
        // "1.2.3.4" is simultaneously a valid address and an ordinary version
        // number -- nothing in the digits separates them, so context has to.
        // Reporting a library version as C2 infrastructure is exactly the false
        // positive that teaches an analyst to ignore the list.
        val strings = setOf(
            "okhttp/3.12.0",
            "version 2.0.1.5",
            "build 1.2.3.4 released",
            "v9.8.7.6",
            "library-4.3.2.1-release",
            "10.0.2.2"
        )

        assertTrue(IocExtractor.extract(strings).ipAddresses.isEmpty())
    }

    @Test
    fun `a bare address in network context is still reported`() {
        // The version guard must not swallow real indicators.
        val strings = setOf("connect to 185.220.101.5", "8.8.8.8", "http://45.33.32.156/x")

        val ips = IocExtractor.extract(strings).ipAddresses

        assertTrue(ips.contains("185.220.101.5"))
        assertTrue(ips.contains("8.8.8.8"))
        assertTrue(ips.contains("45.33.32.156"))
    }

    @Test
    fun `private and reserved addresses are excluded`() {
        assertFalse(IocExtractor.isRoutableIp("10.0.0.1"))
        assertFalse(IocExtractor.isRoutableIp("172.16.5.4"))
        assertFalse(IocExtractor.isRoutableIp("192.168.1.1"))
        assertFalse(IocExtractor.isRoutableIp("127.0.0.1"))
        assertFalse(IocExtractor.isRoutableIp("169.254.1.1"))
        assertFalse(IocExtractor.isRoutableIp("0.0.0.0"))
        assertFalse(IocExtractor.isRoutableIp("224.0.0.1"))
        assertFalse(IocExtractor.isRoutableIp("100.64.0.1"))

        assertTrue(IocExtractor.isRoutableIp("8.8.8.8"))
        assertTrue(IocExtractor.isRoutableIp("185.220.101.5"))
    }

    @Test
    fun `malformed addresses are rejected`() {
        assertFalse(IocExtractor.isIpv4("999.1.1.1"))
        assertFalse(IocExtractor.isIpv4("1.2.3"))
        assertFalse(IocExtractor.isIpv4("1.2.3.4.5"))
        assertFalse(IocExtractor.isIpv4("a.b.c.d"))
        assertFalse(IocExtractor.isIpv4(""))
    }

    // ---- what it should find ----------------------------------------------

    @Test
    fun `extracts a url with its host`() {
        val result = IocExtractor.extract(setOf("POST http://c2-panel.example.tk/gate.php HTTP/1.1"))

        assertTrue(result.urls.any { it.contains("c2-panel.example.tk") })
        assertTrue(result.domains.contains("c2-panel.example.tk"))
        assertTrue(result.cleartextUrls.isNotEmpty())
    }

    @Test
    fun `extracts a routable ip`() {
        val result = IocExtractor.extract(setOf("connect to 185.220.101.5:8443"))

        assertEquals(setOf("185.220.101.5"), result.ipAddresses)
    }

    @Test
    fun `flags throwaway tlds`() {
        val result = IocExtractor.extract(
            setOf("https://update-service.tk/a", "https://cdn.example.com/b")
        )

        assertTrue(result.suspiciousTlds.contains("update-service.tk"))
        assertFalse(result.suspiciousTlds.contains("cdn.example.com"))
        // Both are still real domains -- one is merely on a riskier TLD.
        assertEquals(2, result.domains.size)
    }

    @Test
    fun `separates cleartext from https`() {
        val result = IocExtractor.extract(
            setOf("http://insecure.example.com/x", "https://secure.example.com/y")
        )

        assertEquals(1, result.cleartextUrls.size)
        assertTrue(result.cleartextUrls.first().startsWith("http://"))
        assertEquals(2, result.urls.size)
    }

    @Test
    fun `extracts android file paths`() {
        val result = IocExtractor.extract(
            setOf("/system/bin/su", "/data/data/com.target/databases", "just some text")
        )

        assertTrue(result.filePaths.contains("/system/bin/su"))
        assertTrue(result.filePaths.any { it.startsWith("/data/data") })
    }

    @Test
    fun `extracts crypto wallet addresses`() {
        val result = IocExtractor.extract(
            setOf(
                "send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                "eth 0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
            )
        )

        assertEquals(2, result.cryptoAddresses.size)
    }

    @Test
    fun `strips credentials and port from a host`() {
        assertEquals("evil.example.com", IocExtractor.hostOf("http://user:pass@evil.example.com:8080/path"))
        assertEquals("api.example.com", IocExtractor.hostOf("https://api.example.com/v1/x?y=1"))
        assertEquals(null, IocExtractor.hostOf("not a url"))
    }

    @Test
    fun `a lookalike host does not sneak past the domain check`() {
        assertTrue(IocExtractor.isRealDomain("evil.tk"))
        assertTrue(IocExtractor.isRealDomain("cdn.example.com"))

        assertFalse(IocExtractor.isRealDomain("MainActivity.onCreate"))  // .oncreate is not a TLD
        assertFalse(IocExtractor.isRealDomain("a.b"))                    // too short, unknown TLD
        assertFalse(IocExtractor.isRealDomain("no-dot"))
        assertFalse(IocExtractor.isRealDomain(".leading.com"))
        assertFalse(IocExtractor.isRealDomain("double..dot.com"))
        assertFalse(IocExtractor.isRealDomain("8.8.8.8"))                // an address, not a domain
    }

    // ---- robustness --------------------------------------------------------

    @Test
    fun `empty input yields nothing`() {
        val result = IocExtractor.extract(emptySet())

        assertTrue(result.isEmpty)
        assertEquals(0, result.total)
    }

    @Test
    fun `a huge blob is skipped rather than scanned`() {
        // A packed payload decoded to a string would otherwise cost a full regex
        // sweep per pattern for no useful result.
        val blob = "x".repeat(50_000)

        assertTrue(IocExtractor.extract(setOf(blob)).isEmpty)
    }

    @Test
    fun `output is bounded so one app cannot flood the report`() {
        val many = (1..500).map { "https://host$it.example.com/p" }.toSet()

        assertTrue(IocExtractor.extract(many).domains.size <= 200)
    }

    @Test
    fun `results are deduplicated`() {
        val result = IocExtractor.extract(
            setOf(
                "https://api.example.com/a",
                "https://api.example.com/b",
                "call api.example.com now"
            )
        )

        assertEquals(1, result.domains.size)
    }

    // ---- rule integration --------------------------------------------------

    @Test
    fun `ioc rules fire from extracted evidence`() {
        val ioc = IocExtractor.extract(
            setOf("http://c2.evil.tk/gate", "connect 185.220.101.5", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        )
        val evidence = ScanEvidence(ioc = ioc, deepComplete = true)

        val rules = listOf(
            Rule(id = "IP", name = "hardcoded ip", category = "trojan", severity = "medium",
                score = 25, description = "d", iocIpsMin = 1),
            Rule(id = "TLD", name = "throwaway tld", category = "trojan", severity = "medium",
                score = 25, description = "d", iocSuspiciousTldMin = 1),
            Rule(id = "WALLET", name = "wallet", category = "trojan", severity = "high",
                score = 35, description = "d", iocCryptoAddress = true)
        )

        assertEquals(3, RuleEngine.evaluate(evidence, rules).size)
    }

    @Test
    fun `ioc rules do not fire on a clean app`() {
        val ioc = IocExtractor.extract(
            setOf("https://api.legitimate.com/v1", "androidx.core.app.NotificationCompat")
        )
        val evidence = ScanEvidence(ioc = ioc, deepComplete = true)

        val rules = listOf(
            Rule(id = "IP", name = "n", category = "c", severity = "medium",
                score = 25, description = "d", iocIpsMin = 1),
            Rule(id = "TLD", name = "n", category = "c", severity = "medium",
                score = 25, description = "d", iocSuspiciousTldMin = 1),
            Rule(id = "WALLET", name = "n", category = "c", severity = "high",
                score = 35, description = "d", iocCryptoAddress = true)
        )

        assertTrue(RuleEngine.evaluate(evidence, rules).isEmpty())
    }

    @Test
    fun `a matched indicator is reported as the reason`() {
        // The user is told which domain triggered the rule, so the accusation is
        // checkable rather than taken on faith.
        val ioc = IocExtractor.extract(setOf("https://c2.evil.tk/gate"))
        val evidence = ScanEvidence(ioc = ioc, deepComplete = true)
        val rule = Rule(
            id = "TLD", name = "n", category = "c", severity = "medium",
            score = 25, description = "d", iocSuspiciousTldMin = 1
        )

        val hit = RuleEngine.evaluate(evidence, listOf(rule)).single()

        assertTrue(hit.matchedStrings.any { it.contains("evil.tk") })
    }

    // ---- resistance to hostile input ---------------------------------------

    @Test
    fun `a string of thousands of labels does not exhaust the stack`() {
        // Found by the parser fuzzer, not by review. Java recurses once per
        // iteration of a repeated group, so an unbounded label count let this
        // input -- which costs an attacker nothing to place in a DEX -- kill the
        // scan with a StackOverflowError. An antivirus that a crafted file can
        // switch off is the failure mode that matters most here.
        val hostile = "a" + ".a".repeat(5_000)

        val result = IocExtractor.extract(setOf(hostile))

        assertTrue(result.domains.isEmpty())
    }

    @Test
    fun `a long dotted string inside a url does not exhaust the stack`() {
        val hostile = "http://" + "a.".repeat(5_000) + "com"

        IocExtractor.extract(setOf(hostile))
    }

    @Test
    fun `bounding the label count still accepts real domains`() {
        // The fix caps repetition, so this pins that ordinary hosts -- including
        // deep ones -- are unaffected by the bound.
        val strings = setOf(
            "https://api.example.com/v1",
            "https://a.b.c.d.example.co.uk/path"
        )

        val domains = IocExtractor.extract(strings).domains

        assertTrue(domains.any { it.contains("api.example.com") })
        assertTrue(domains.any { it.contains("a.b.c.d.example.co.uk") })
    }

    // ---- found by the corpus run -------------------------------------------

    @Test
    fun `xml namespaces are not network endpoints`() {
        // Every APK built with the Android toolchain carries these. Counting
        // them made "talks to the network in the clear" true of the entire
        // ecosystem, and a finding that fires on everything identifies nothing.
        val strings = setOf(
            "http://schemas.android.com/apk/res-auto",
            "http://schemas.android.com/apk/res/android",
            "http://www.w3.org/2000/svg",
            "http://www.apache.org/licenses/LICENSE-2.0"
        )

        val ioc = IocExtractor.extract(strings)

        assertTrue("namespaces reported as cleartext: ${ioc.cleartextUrls}", ioc.cleartextUrls.isEmpty())
        assertTrue("namespaces reported as domains: ${ioc.domains}", ioc.domains.isEmpty())
    }

    @Test
    fun `a real cleartext endpoint is still reported`() {
        // The exclusion must be about namespaces, not about http:// generally.
        val ioc = IocExtractor.extract(setOf("http://api.tracker-host.com/collect"))

        assertTrue(ioc.cleartextUrls.isNotEmpty())
        assertTrue(ioc.domains.any { it.contains("tracker-host.com") })
    }

    @Test
    fun `a string that merely looks like a wallet is rejected`() {
        // The corpus run reported this as an embedded ransom wallet. It is 27
        // base58 characters and nothing else -- no valid checksum, so not an
        // address. Accusing an app of carrying a ransom wallet is too serious a
        // claim to make on a shape test.
        val ioc = IocExtractor.extract(setOf("1r7Y4hRSo4F1Esrbw5SdK9GHD3Q"))

        assertTrue("invalid checksum accepted: ${ioc.cryptoAddresses}", ioc.cryptoAddresses.isEmpty())
    }

    @Test
    fun `a genuine bitcoin address is still reported`() {
        // Satoshi's address from the genesis block: a real, checksummed address.
        val genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"

        val ioc = IocExtractor.extract(setOf("send to $genesis now"))

        assertTrue("valid address rejected", ioc.cryptoAddresses.contains(genesis))
    }

    @Test
    fun `a bech32 address is still reported`() {
        // Segwit uses a different checksum scheme, so it is accepted on the
        // strength of its prefix and length rather than a base58 check.
        val bech32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"

        val ioc = IocExtractor.extract(setOf(bech32))

        assertTrue(ioc.cryptoAddresses.contains(bech32))
    }

    @Test
    fun `an ethereum address is still reported`() {
        val eth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"

        assertTrue(IocExtractor.extract(setOf(eth)).cryptoAddresses.contains(eth))
    }
}
