package com.sentinel.antivirus.ui

/** Every distinct screen in the app, mirroring the prototype's state machine. */
sealed class Screen {
    data object Dashboard : Screen()
    data class Apps(val filter: String = "all") : Screen()
    data class Detail(val appId: String, val tab: String = "overview") : Screen()
    data object Permissions : Screen()
    data object Accessibility : Screen()
    data object Foreground : Screen()
    data object Scan : Screen()
    data object Apk : Screen()
    data object Storage : Screen()
    data object Protection : Screen()

    /** Passcode lock. mode = "setup" (create) or "disable" (gate turning protection off). */
    data class Lock(val mode: String) : Screen()

    /** Live scan of installed apps' signatures against VirusTotal. */
    data object VtScan : Screen()
}

/** Navigation surface handed to each screen builder. */
interface Nav {
    /** Push a new screen onto the back stack. */
    fun go(screen: Screen)

    /** Replace the whole stack with a single root screen (bottom-nav taps). */
    fun reset(screen: Screen)

    /** Replace the current top screen in place (e.g. switching detail tabs). */
    fun replaceTop(screen: Screen)

    /** Pop the back stack (in-content back arrows). */
    fun back()

    fun openApp(id: String) = go(Screen.Detail(id))
    fun setFilter(filter: String) = go(Screen.Apps(filter))

    // ---- app actions (implemented by the host activity) ----

    /** Entry point for the protection toggle. Turning off routes through the passcode gate. */
    fun requestSetProtection(on: Boolean)

    /** Apply the protection state after any gating (start/stop the service). */
    fun applyProtection(on: Boolean)

    fun isProtectionOn(): Boolean

    /** Toggle the floating shield overlay (handles the draw-over-apps permission). */
    fun requestSetShield(on: Boolean)

    fun isShieldOn(): Boolean

    fun hasPasscode(): Boolean

    /** Run a coroutine on the host's lifecycle scope (main dispatcher). */
    fun launch(block: suspend () -> Unit)

    /** Open the system file picker to scan an APK against VirusTotal. */
    fun requestPickApk()
}
