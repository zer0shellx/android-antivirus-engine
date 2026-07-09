package com.avengine.antivirus.domain.usecase

import com.avengine.antivirus.domain.model.ScanMatch
import com.avengine.antivirus.domain.model.ThreatHandlingResult
import com.avengine.antivirus.domain.ports.QuarantineRepository
import com.avengine.antivirus.domain.ports.TelemetryReporter

class HandleThreatUseCase<T>(
    private val quarantineRepository: QuarantineRepository<T>,
    private val telemetryReporter: TelemetryReporter<T>,
) {
    suspend fun handle(match: ScanMatch<T>): ThreatHandlingResult<T> {
        val quarantine = quarantineRepository.quarantine(match)
        val verdict = if (quarantine.quarantined) "quarantined" else "flagged"
        telemetryReporter.report(match, verdict)
        return ThreatHandlingResult(match = match, quarantine = quarantine)
    }
}
