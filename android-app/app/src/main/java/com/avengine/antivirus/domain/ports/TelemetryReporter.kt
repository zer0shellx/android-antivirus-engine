package com.avengine.antivirus.domain.ports

import com.avengine.antivirus.domain.model.ScanMatch

interface TelemetryReporter<T> {
    suspend fun report(match: ScanMatch<T>, verdict: String)
}
