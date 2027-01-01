"""Validate stage: do real parsers (pikepdf, Pillow, zipfile, pefile) accept the file?"""

from polyshield.engine.validation import validate_file


def analyse(path: str, context: dict | None = None) -> dict:
    return validate_file(path, (context or {}).get("previous") or {})
