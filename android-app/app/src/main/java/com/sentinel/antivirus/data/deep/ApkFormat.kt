package com.sentinel.antivirus.data.deep

/**
 * What kind of Android package an archive actually is.
 *
 * The scanner used to assume one shape: `classes.dex` and `AndroidManifest.xml`
 * at the archive root. That is only true of a plain, whole APK. An App Bundle
 * puts everything under a module directory, and a split ships a fragment of an
 * app with no code of its own. Fed either one, a root-only collector finds no
 * DEX and reports the scan incomplete — which reads as "we could not analyse
 * this" when the truth is "we were looking in the wrong place".
 */
enum class ApkFormat {
    /** A complete, installable APK. Code and manifest at the archive root. */
    APK,

    /**
     * A split: a configuration or feature fragment of an installed app.
     *
     * Structurally an APK, but it declares `split="..."` and usually carries no
     * code at all — a density or language split is nothing but resources. Its
     * incompleteness is expected, not a failure.
     */
    SPLIT,

    /**
     * An Android App Bundle (.aab). A publishing format, not an installable one.
     *
     * Worth recognising because it is what a developer or a leaked build looks
     * like on disk, and because its manifest is protobuf rather than binary XML —
     * so component analysis cannot run on it, and must say so rather than
     * silently return nothing.
     */
    BUNDLE,

    /** A zip, but not an Android package. */
    UNKNOWN;

    val isBundle: Boolean get() = this == BUNDLE
}

/**
 * Where the interesting files live inside a given package format.
 *
 * Rather than teach the collector three layouts, entry names are normalised to
 * the plain-APK shape once, here. `base/dex/classes.dex` becomes
 * `classes.dex`, and every existing check — the DEX reader, the ELF reader, the
 * evasion analyzer's path rules — keeps working unchanged on formats they were
 * never written for.
 */
object ApkLayout {

    /** Present at the root of every App Bundle; produced only by bundletool. */
    private const val BUNDLE_MARKER = "BundleConfig.pb"

    /**
     * Identifies the format from the archive's entry names alone.
     *
     * Names only: this runs before anything is inflated, so a hostile archive
     * cannot influence the decision by what it contains, only by what it claims
     * to be called.
     */
    fun detect(entryNames: Collection<String>): ApkFormat {
        val names = entryNames.toSet()
        if (names.any { it == BUNDLE_MARKER || it.startsWith("BUNDLE-METADATA/") }) {
            return ApkFormat.BUNDLE
        }
        // A bundle module always pairs a manifest with a dex/ or res/ directory
        // under the same prefix. Checked second so a stripped bundle without the
        // marker file is still recognised.
        if (names.any { it.endsWith("/manifest/AndroidManifest.xml") }) return ApkFormat.BUNDLE
        if (names.contains("AndroidManifest.xml")) return ApkFormat.APK
        return ApkFormat.UNKNOWN
    }

    /**
     * The plain-APK path for an entry, given the archive's format.
     *
     * Only bundles need rewriting. Returns null when the entry belongs to the
     * bundle's own metadata rather than to any module — those are build records,
     * not app content, and letting them through would have the evasion analyzer
     * reporting `BUNDLE-METADATA/...` as a payload hidden outside `lib/`.
     */
    fun normalise(name: String, format: ApkFormat): String? {
        if (format != ApkFormat.BUNDLE) return name
        if (name == BUNDLE_MARKER || name.startsWith("BUNDLE-METADATA/")) return null
        if (name.startsWith("META-INF/")) return name

        val slash = name.indexOf('/')
        if (slash <= 0) return null
        val module = name.substring(0, slash)
        val rest = name.substring(slash + 1)

        // Inside a module the layout mirrors an APK, one directory deeper, with
        // the manifest moved into its own folder.
        return when {
            rest.startsWith("manifest/") -> rest.removePrefix("manifest/")
            rest.startsWith("dex/") -> rest.removePrefix("dex/")
            rest.startsWith("lib/") || rest.startsWith("assets/") ||
                rest.startsWith("res/") || rest.startsWith("root/") -> rest.removePrefix("root/")
            // Anything else in a module is still that module's content; keep it
            // qualified so two modules' files cannot collide and register as a
            // duplicate-entry defect.
            else -> "$module/$rest"
        }
    }

    /**
     * Name a split declares for itself, or null for a base/whole APK.
     *
     * Read from the manifest's `split` attribute rather than the filename: a
     * file on disk can be called anything, and the manifest is what the
     * installer actually honours.
     */
    fun splitName(elements: List<AxmlElement>): String? = elements
        .firstOrNull { it.name == "manifest" }
        ?.attributes?.get("split")
        ?.takeIf { it.isNotBlank() }
}
