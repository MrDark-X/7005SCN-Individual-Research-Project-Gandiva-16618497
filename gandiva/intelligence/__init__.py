"""Offline product/version intelligence abstractions."""

from gandiva.intelligence.matcher import IntelligenceMatcher
from gandiva.intelligence.models import IntelligenceMatch, IntelligenceRecord, TechnologyFingerprint
from gandiva.intelligence.provider import FixtureIntelligenceProvider

__all__ = ["FixtureIntelligenceProvider", "IntelligenceMatch", "IntelligenceMatcher",
           "IntelligenceRecord", "TechnologyFingerprint"]
