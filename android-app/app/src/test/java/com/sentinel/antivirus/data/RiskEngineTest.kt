package com.sentinel.antivirus.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class RiskEngineTest {

    private fun app(
        perms: List<String> = emptyList(),
        installer: String = "Play Store",
        services: List<ServiceInfo> = emptyList(),
        sig: SigMatch? = null
    ) = AppInfo(
        id = "t", name = "Test", pkg = "com.test", ver = "1.0", installed = "-", updated = "-",
        installer = installer, system = false, target = 34, min = 24, size = "1 MB",
        iconBg = 0xFF000000, perms = perms, services = services, sig = sig
    )

    @Before
    fun setUp() {
        RiskEngine.threshold = 70
    }

    @Test
    fun `clean Play Store app scores the base value`() {
        assertEquals(3, RiskEngine.scoreOf(app()))
    }

    @Test
    fun `signature match adds its weight`() {
        val score = RiskEngine.scoreOf(app(sig = SigMatch("Demo-Trojan-Generic", "trojan", "high", "sha256")))
        assertEquals(33, score)
    }

    @Test
    fun `accessibility plus sideload compounds risk`() {
        val score = RiskEngine.scoreOf(app(perms = listOf("Accessibility"), installer = "Unknown source"))
        // base 3 + accessibility 25 + sideload 12
        assertEquals(40, score)
    }

    @Test
    fun `score never exceeds 100`() {
        val loaded = app(
            perms = listOf("Accessibility", "Overlay", "Package Install", "Notification Listener", "Camera", "Microphone", "Location", "SMS"),
            installer = "Unknown source",
            services = listOf(ServiceInfo("S", "svc", exported = true, perms = emptyList())),
            sig = SigMatch("Demo-Trojan-Generic", "trojan", "high", "sha256")
        )
        assertTrue(RiskEngine.scoreOf(loaded) <= 100)
    }

    @Test
    fun `severity colors map by level`() {
        assertEquals(RiskEngine.RD, RiskEngine.severityColor("high"))
        assertEquals(RiskEngine.AM, RiskEngine.severityColor("medium"))
        assertEquals(RiskEngine.GR, RiskEngine.severityColor("info"))
    }
}
