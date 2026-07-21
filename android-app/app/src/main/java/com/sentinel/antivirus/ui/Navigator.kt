package com.sentinel.antivirus.ui

/** Every distinct screen in the app, mirroring the prototype's state machine. */
sealed class Screen {
    data object Dashboard : Screen()
    data class Apps(val filter: String = "all") : Screen()
    data class Detail(val appId: String, val tab: String = "overview") : Screen()
    data object Permissions : Screen()

    /** Every installed app that holds one permission (e.g. "Microphone"). */
    data class PermissionApps(val perm: String) : Screen()

    data object Accessibility : Screen()
    data object Foreground : Screen()
    data object Scan : Screen()
    data object Apk : Screen()
    data object Storage : Screen()
    data object Protection : Screen()
    data object Quarantine : Screen()
    data object Settings : Screen()

    /** Passcode lock. mode = "setup" (create) or "disable" (gate turning protection off). */
    data class Lock(val mode: String) : Screen()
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
    fun openPermission(perm: String) = go(Screen.PermissionApps(perm))

    // ---- app actions (implemented by the host activity) ----

    /** Entry point for the protection toggle. Turning off routes through the passcode gate. */
    fun requestSetProtection(on: Boolean)

    /** Apply the protection state after any gating (start/stop the service). */
    fun applyProtection(on: Boolean)

    fun isProtectionOn(): Boolean

    /** Toggle the floating shield overlay (handles the draw-over-apps permission). */
    fun requestSetShield(on: Boolean)

    fun isShieldOn(): Boolean

    /** Toggle the local VPN network firewall (handles the VPN consent prompt). */
    fun requestSetVpn(on: Boolean)

    fun isVpnOn(): Boolean

    fun hasPasscode(): Boolean

    /** Open the system file picker, hash the chosen file against the signature DB, and show the result. */
    fun pickApkForScan()

    /** Pick a folder (SAF) and scan every APK/archive inside it against the signature DB. */
    fun pickFolderToScan()

    /** Pull the latest signature bundle from the backend (GET /signatures). */
    fun syncSignatures()

    // ---- remediation ----

    /** Launch the system uninstaller for an installed package. */
    fun uninstallApp(pkg: String)

    /** Mark a detected app as ignored (won't be flagged again). */
    fun ignoreApp(appId: String)

    /** Encrypt-and-store the currently scanned APK file into the quarantine vault. */
    fun quarantineScannedFile()

    /** Remove an item permanently from the quarantine vault. */
    fun deleteQuarantined(id: String)

    /** Show a short transient message. */
    fun toast(message: String)
}
