package com.sentinel.antivirus.data.deep

/** One declared component: an activity, service, receiver or provider. */
data class ManifestComponent(
    val type: String,
    val name: String,
    /**
     * Whether other apps can reach it. Android's own default is used when the
     * attribute is absent: a component with an intent filter is exported unless
     * it says otherwise, which is the source of a great many accidental holes.
     */
    val exported: Boolean,
    /** A permission another app must hold to invoke it. Null means anyone may. */
    val permission: String?,
    /** Intent actions it responds to. */
    val actions: List<String> = emptyList(),
    /** URI schemes it claims, e.g. `myapp` or `https`. */
    val schemes: List<String> = emptyList()
) {
    /**
     * Reachable by any app on the device with nothing checking the caller.
     *
     * Usually a bug rather than malice, but it is attack surface either way:
     * another app can start it, feed it data, or trigger whatever it does.
     */
    val unprotected: Boolean get() = exported && permission.isNullOrEmpty()
}

/** What the compiled manifest says about an app's structure. */
data class ComponentEvidence(
    val components: List<ManifestComponent> = emptyList(),
    val permissions: List<String> = emptyList(),
    /** Permissions the app *defines* for others, not the ones it requests. */
    val customPermissions: List<String> = emptyList(),
    val packageName: String? = null,
    val versionName: String? = null,
    val minSdk: Int = 0,
    val targetSdk: Int = 0,
    val debuggable: Boolean = false,
    val allowsBackup: Boolean = true,
    val usesCleartextTraffic: Boolean? = null,
    /** False when the manifest could not be parsed. Absent, not clean. */
    val complete: Boolean = false
) {
    val exportedUnprotected: List<ManifestComponent> get() = components.filter { it.unprotected }
    val deepLinkSchemes: List<String> get() = components.flatMap { it.schemes }.distinct()

    fun ofType(type: String): List<ManifestComponent> = components.filter { it.type == type }

    companion object {
        val NONE = ComponentEvidence()
    }
}

/**
 * Turns a compiled `AndroidManifest.xml` into component-level security facts.
 *
 * The manifest is the app's declaration of what it can do and what it exposes.
 * Reading it directly — rather than via `PackageManager` — means a downloaded
 * APK can be analysed *before* it is installed, which is exactly when the answer
 * matters most.
 */
object ComponentAnalyzer {

    private const val ANDROID_NAME = "name"
    private const val EXPORTED = "exported"
    private const val PERMISSION = "permission"

    private val COMPONENT_TAGS = mapOf(
        "activity" to "activity",
        "activity-alias" to "activity",
        "service" to "service",
        "receiver" to "receiver",
        "provider" to "provider"
    )

    fun analyze(manifestBytes: ByteArray): ComponentEvidence {
        val elements = AxmlParser.parse(manifestBytes)
        if (elements.isEmpty()) return ComponentEvidence.NONE

        val components = mutableListOf<ManifestComponent>()
        val permissions = mutableListOf<String>()
        val custom = mutableListOf<String>()
        var packageName: String? = null
        var versionName: String? = null
        var minSdk = 0
        var targetSdk = 0
        var debuggable = false
        var allowBackup = true
        var cleartext: String? = null

        // Component state, accumulated until the next component starts. Intent
        // filters are siblings-in-depth of the component they belong to, so they
        // have to be attached as we go rather than looked up afterwards.
        var currentType: String? = null
        var currentName: String? = null
        var currentExported: String? = null
        var currentPermission: String? = null
        var currentDepth = -1
        val actions = mutableListOf<String>()
        val schemes = mutableListOf<String>()
        var sawIntentFilter = false

        fun flush() {
            val type = currentType ?: return
            val name = currentName ?: return
            components.add(
                ManifestComponent(
                    type = type,
                    name = name,
                    // Android's default: exported when an intent filter is
                    // present and the attribute is absent. Assuming false would
                    // hide the most common accidental exposure there is.
                    exported = currentExported?.equals("true", true) ?: sawIntentFilter,
                    permission = currentPermission,
                    actions = actions.toList(),
                    schemes = schemes.toList()
                )
            )
            currentType = null
            currentName = null
            currentExported = null
            currentPermission = null
            actions.clear()
            schemes.clear()
            sawIntentFilter = false
        }

        for (el in elements) {
            // A component ends when something at or above its depth begins.
            if (currentType != null && el.depth <= currentDepth && COMPONENT_TAGS.containsKey(el.name)) {
                flush()
            }

            when (el.name) {
                "manifest" -> {
                    packageName = el.attr("package") ?: packageName
                    versionName = el.attr("versionName") ?: versionName
                }

                "uses-sdk" -> {
                    minSdk = el.attr("minSdkVersion")?.toIntOrNull() ?: minSdk
                    targetSdk = el.attr("targetSdkVersion")?.toIntOrNull() ?: targetSdk
                }

                "application" -> {
                    debuggable = el.boolAttr("debuggable")
                    allowBackup = el.attr("allowBackup")?.equals("false", true)?.not() ?: true
                    cleartext = el.attr("usesCleartextTraffic")
                }

                "uses-permission", "uses-permission-sdk-23" ->
                    el.attr(ANDROID_NAME)?.let(permissions::add)

                "permission" -> el.attr(ANDROID_NAME)?.let(custom::add)

                in COMPONENT_TAGS -> {
                    flush()
                    currentType = COMPONENT_TAGS[el.name]
                    currentName = el.attr(ANDROID_NAME)
                    currentExported = el.attr(EXPORTED)
                    currentPermission = el.attr(PERMISSION)
                    currentDepth = el.depth
                }

                "intent-filter" -> if (currentType != null) sawIntentFilter = true

                "action" -> if (currentType != null) el.attr(ANDROID_NAME)?.let(actions::add)

                // A <data> scheme is what makes a component reachable from a
                // link -- the entry point for deep-link abuse.
                "data" -> if (currentType != null) el.attr("scheme")?.let(schemes::add)
            }
        }
        flush()

        return ComponentEvidence(
            components = components,
            permissions = permissions,
            customPermissions = custom,
            packageName = packageName,
            versionName = versionName,
            minSdk = minSdk,
            targetSdk = targetSdk,
            debuggable = debuggable,
            allowsBackup = allowBackup,
            usesCleartextTraffic = cleartext?.equals("true", true),
            complete = true
        )
    }
}
