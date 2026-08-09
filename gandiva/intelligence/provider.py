"""Offline fixture-backed intelligence provider."""

from collections.abc import Iterable

from gandiva.intelligence.models import IntelligenceRecord


class FixtureIntelligenceProvider:
    """Supply caller-provided records without network access."""

    def __init__(self, records: Iterable[IntelligenceRecord] = ()) -> None:
        self._records = tuple(records)

    def records_for(self, product: str) -> tuple[IntelligenceRecord, ...]:
        normalized = product.strip().lower()
        return tuple(record for record in self._records if record.product.strip().lower() == normalized)
