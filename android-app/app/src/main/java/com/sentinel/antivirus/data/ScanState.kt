package com.sentinel.antivirus.data

import com.sentinel.antivirus.network.VtResult

/** Result of the on-demand APK-file scan (picked via the system file picker). */
object ApkScanState {
    var fileName: String? = null
    var size: String? = null
    var hash: String? = null
    var result: VtResult? = null
    var scanning: Boolean = false

    fun reset() {
        fileName = null; size = null; hash = null; result = null; scanning = false
    }
}
