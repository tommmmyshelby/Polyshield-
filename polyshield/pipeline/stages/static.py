"""Static stage: signature scan, structure map and entropy (the file is never run)."""

from polyshield.engine.structure import analyse_file


def analyse(path: str, context: dict | None = None) -> dict:
    return analyse_file(path)
