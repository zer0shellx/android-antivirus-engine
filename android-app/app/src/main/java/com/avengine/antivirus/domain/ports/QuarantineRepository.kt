package com.avengine.antivirus.domain.ports

import com.avengine.antivirus.domain.model.QuarantineResult
import com.avengine.antivirus.domain.model.ScanMatch

interface QuarantineRepository<T> {
    fun quarantine(match: ScanMatch<T>): QuarantineResult
}
