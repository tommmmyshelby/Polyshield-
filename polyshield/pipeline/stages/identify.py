"""Identify stage: compare what the file claims to be with what it looks like."""

from polyshield.engine.identify import identify


def analyse(path: str, context: dict | None = None) -> dict:
    context = context or {}
    return identify(path, context.get("declared_ext"), context.get("declared_mime"))
