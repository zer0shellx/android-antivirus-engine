package com.avengine.antivirus.model

import android.net.Uri

data class ScanMatch(
    val fileName: String,
    val documentUri: Uri,
    val signature: Signature,
)
