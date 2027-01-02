"""Polyglot stage: decide the polyglot label from the evidence of earlier stages."""

from polyshield.engine.polyglot import decide


def analyse(path: str, context: dict | None = None) -> dict:
    # The file itself is not opened here; only the earlier results are read.
    return decide((context or {}).get("previous") or {})
