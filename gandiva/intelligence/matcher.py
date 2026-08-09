"""Conservative product/version matching against offline records."""

from gandiva.intelligence.models import IntelligenceMatch, TechnologyFingerprint
from gandiva.intelligence.provider import FixtureIntelligenceProvider


class IntelligenceMatcher:
    """Match exact normalized versions without claiming vulnerability validation."""

    def __init__(self, provider: FixtureIntelligenceProvider) -> None:
        self.provider = provider

    def match(self, fingerprint: TechnologyFingerprint) -> IntelligenceMatch:
        records = self.provider.records_for(fingerprint.product)
        if not records:
            return IntelligenceMatch("unknown", "low", fingerprint)
        if not fingerprint.version:
            return IntelligenceMatch("insufficient_version", "low", fingerprint)
        for record in records:
            if record.version.strip().lower() == fingerprint.version.strip().lower():
                return IntelligenceMatch("exact_match", "high", fingerprint, record.reference_id,
                                         record.severity, record.summary)
        return IntelligenceMatch("probable_match", "medium", fingerprint)
