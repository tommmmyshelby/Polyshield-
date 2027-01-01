"""Validate stage: run the real parsers where there is evidence for a format.

Which parsers run
  Only for formats with some evidence: a structure found by the file map, a
  header in a valid position, the uploader's claim, or a content detector's
  answer. A ZIP-based format (DOCX, JAR...) is checked with the ZIP parser.

Three kinds of check
  whole file  the parser receives the file exactly as uploaded
              (this is what decides "polyglot" in the next stage)
  carved      a structure that does not cover the whole file is cut out and
              checked on its own (is the hidden part itself valid?)
  embedded    headers found where a normal program would not read them are
              located, cut out and checked (e.g. a PNG stored inside a PDF)
"""

import mmap
from pathlib import Path

from polyshield.engine.locators import LOCATORS
from polyshield.engine.validators import validate
from polyshield.registry import Registry, load_registry

VALIDATABLE = {"pdf", "jpeg", "png", "gif", "zip", "pe"}
MAX_EMBEDDED_PER_FORMAT = 3


def _zip_markers(registry: Registry) -> dict:
    return {
        spec.id: spec.zip_markers
        for spec in registry.formats.values()
        if spec.built_on == "zip" and spec.zip_markers
    }


def evidence_formats(previous: dict, registry: Registry) -> dict[str, list[str]]:
    """Which formats to check, and why (for the report)."""
    reasons: dict[str, list[str]] = {}

    def add(fmt, why):
        if fmt and fmt in registry.formats:
            base = registry.base_of(fmt)
            if base in VALIDATABLE and why not in reasons.setdefault(base, []):
                reasons[base].append(why)

    identify = previous.get("identify") or {}
    declared = identify.get("declared") or {}
    for fmt in declared.get("formats_by_extension", []) + declared.get("formats_by_mime", []):
        add(fmt, "claimed by the upload")
    for detector in ("libmagic", "magika"):
        add((identify.get(detector) or {}).get("format"), f"detected by {detector}")

    static = previous.get("static") or {}
    for structure in static.get("structures", []):
        add(structure["format"], "structure found in the file map")
    for fmt in (static.get("scan") or {}).get("candidate_formats", []):
        add(fmt, "header in a valid position")
    return reasons


def run_validation(data, path: str, previous: dict, registry: Registry | None = None) -> dict:
    registry = registry or load_registry()
    markers = _zip_markers(registry)
    size = len(data)
    reasons = evidence_formats(previous, registry)
    findings: list[dict] = []

    def add(code, severity, message):
        findings.append({"code": code, "severity": severity, "message": message})

    def name(fmt):
        return registry.get(fmt).name

    # 1. Whole file, as uploaded.
    whole = {fmt: validate(path, fmt, markers) for fmt in sorted(reasons)}

    # 2. Structures that do not cover the whole file, cut out and checked alone.
    carved = []
    for structure in (previous.get("static") or {}).get("structures", []):
        fmt = registry.base_of(structure["format"])
        start, end = structure["start"], structure["end"]
        if fmt in VALIDATABLE and (start, end) != (0, size) and end > start:
            result = validate(bytes(data[start:end]), fmt, markers)
            carved.append({"format": fmt, "start": start, "end": end, **_brief(result)})

    # 3. Headers where normal programs would not look: locate, cut out, check.
    embedded = []
    formats = ((previous.get("static") or {}).get("scan") or {}).get("formats", {})
    for fmt, info in formats.items():
        locator = LOCATORS.get(registry.get(fmt).locator or "")
        for offset in info.get("headers_elsewhere", [])[:MAX_EMBEDDED_PER_FORMAT]:
            span = locator(data, offset) if locator else None
            if span is None or not span.complete:
                continue
            result = validate(bytes(data[span.start : span.end]), fmt, markers)
            embedded.append({"format": fmt, "start": span.start, "end": span.end, **_brief(result)})

    # Findings
    claimed = set()
    identify = previous.get("identify") or {}
    declared = identify.get("declared") or {}
    for fmt in declared.get("formats_by_extension", []) + declared.get("formats_by_mime", []):
        claimed.add(registry.base_of(fmt))

    for fmt, result in whole.items():
        if fmt in claimed and not result["accepted"]:
            add(
                "claimed_format_refused",
                "medium",
                f"The file claims to be {name(fmt)}, but the {result['parser']} parser refuses it "
                f"({(result['errors'] or ['no reason given'])[0]}).",
            )
        elif result["accepted"] and not result["clean"]:
            problem = (result["warnings"] or ["damage was tolerated"])[0]
            add(
                "opens_only_with_repairs",
                "low",
                f"{name(fmt)}: the {result['parser']} parser opens the file, "
                f"but not cleanly: {problem}.",
            )
        for warning in result["warnings"]:
            if "zip bomb" in warning or "decompression limit" in warning:
                add("possible_zip_bomb", "medium", f"ZIP: {warning}.")
            elif "escape the extraction folder" in warning:
                add("unsafe_zip_paths", "medium", f"ZIP: {warning} (a 'zip slip' trick).")
        if any("too large to decode safely" in e for e in result["errors"]):
            add("possible_image_bomb", "medium", f"{name(fmt)}: {result['errors'][0]}.")

    for item in carved:
        if item["accepted"] and not whole.get(item["format"], {}).get("accepted"):
            add(
                "valid_hidden_structure",
                "medium",
                f"The {name(item['format'])} at bytes "
                f"{item['start']:,}–{item['end'] - 1:,} is valid "
                f"when cut out, but its parser does not accept the file as a whole.",
            )
    for item in embedded:
        if item["accepted"]:
            add(
                "embedded_valid_file",
                "info",
                f"A complete, valid {name(item['format'])} is stored inside the file at bytes "
                f"{item['start']:,}–{item['end'] - 1:,}.",
            )

    return {
        "checked": {fmt: reasons[fmt] for fmt in sorted(reasons)},
        "whole_file": whole,
        "carved": carved,
        "embedded": embedded,
        "accepted": sorted(f for f, r in whole.items() if r["accepted"]),
        "accepted_clean": sorted(f for f, r in whole.items() if r["accepted"] and r["clean"]),
        "findings": findings,
        "registry": registry.digest,
    }


def _brief(result: dict) -> dict:
    return {
        "accepted": result["accepted"],
        "clean": result["clean"],
        "errors": result["errors"][:2],
        "warnings": result["warnings"][:2],
    }


def validate_file(path: str | Path, previous: dict) -> dict:
    path = str(path)
    with open(path, "rb") as handle:
        if Path(path).stat().st_size == 0:
            return run_validation(b"", path, previous)
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return run_validation(data, path, previous)
