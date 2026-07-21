package com.sentinel.antivirus.data

/**
 * The one source of truth for turning Android permission constants into the
 * friendly names the engine, the UI, and the ML feature extractor all speak.
 *
 * This used to live as a hand-copied map inside both [AppCatalog] (on-device)
 * and the offline `FeatureDumpTest` harness. Two copies of the same map is a
 * silent train/serve skew waiting to happen: the day one side gains a mapping
 * the other lacks, the same APK gets a different feature vector on the device
 * than it did during training, and every downstream weight is judged against
 * the wrong evidence. It is named once, here, with no Android imports so a
 * plain-JVM unit test can read the exact same vocabulary the device does.
 */
object PermissionVocabulary {

    /** Android `uses-permission` constant -> the friendly name the engine uses. */
    val PERM_MAP = mapOf(
        "android.permission.CAMERA" to "Camera",
        "android.permission.RECORD_AUDIO" to "Microphone",
        "android.permission.ACCESS_FINE_LOCATION" to "Location",
        "android.permission.ACCESS_COARSE_LOCATION" to "Location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Location",
        "android.permission.READ_SMS" to "SMS",
        "android.permission.SEND_SMS" to "SMS",
        "android.permission.RECEIVE_SMS" to "SMS",
        "android.permission.READ_CONTACTS" to "Contacts",
        "android.permission.WRITE_CONTACTS" to "Contacts",
        "android.permission.READ_EXTERNAL_STORAGE" to "Storage",
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Storage",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Storage",
        "android.permission.READ_MEDIA_IMAGES" to "Storage",
        "android.permission.READ_MEDIA_VIDEO" to "Storage",
        "android.permission.READ_MEDIA_AUDIO" to "Storage",
        "android.permission.READ_PHONE_STATE" to "Phone",
        "android.permission.CALL_PHONE" to "Phone",
        "android.permission.READ_CALL_LOG" to "Phone",
        "android.permission.BLUETOOTH" to "Bluetooth",
        "android.permission.BLUETOOTH_CONNECT" to "Bluetooth",
        "android.permission.BLUETOOTH_SCAN" to "Bluetooth",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Overlay",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Package Install"
    )

    /**
     * A service's `android:permission` -> the friendly name it earns the app.
     *
     * These are not requested with `uses-permission`; an app declares a service
     * *guarded by* one of these bind permissions, which is how it registers as an
     * accessibility or notification-listener service. Both are high-value targets
     * for spyware, so the feature extractor must see them the same way whether it
     * reads a live [android.content.pm.PackageManager] or a statically-parsed
     * manifest.
     */
    val SERVICE_BIND_PERMISSIONS = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "Accessibility",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "Notification Listener"
    )
}
