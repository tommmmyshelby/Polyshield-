"""The file map: which bytes belong to which format, and what is left over.

Steps
1. For every format whose header sits where a real parser accepts it, run
   that format's locator to find where its structure starts and ends.
   ZIP is found from its end record, because that is how ZIP readers work.
2. Cut the file into regions: each byte range is owned by one structure,
   by several (an overlap), or by none (prepended / appended / gap data).
3. Measure the entropy of every region.
4. Turn what is unusual into findings, in plain language.

This stage still does not decide "polyglot": the parsers in the next stage
must confirm that each structure is really accepted. It shows *where* to look.
"""

import mmap
from dataclasses import asdict
from pathlib import Path

from polyshield.engine.entropy import profile, shannon
from polyshield.engine.locators import LOCATORS, Span, locate_zip
from polyshield.engine.signatures import scan_bytes
from polyshield.registry import Registry, load_registry

PADDING_LIMIT = 512  # a few zero/whitespace bytes after a structure are harmless padding
PADDING_BYTES = set(b"\x00\r\n \t")
MAX_HITS_REPORTED = 100


def _zip_subtype(span: Span, registry: Registry) -> str | None:
    """Recognise ZIP-based formats (DOCX, ODT, EPUB, JAR, APK) from their member names."""
    names = set(span.details.get("names", []))
    for spec in registry.formats.values():
        if spec.built_on == "zip" and spec.zip_markers and set(spec.zip_markers) <= names:
            return spec.id
    return None


def locate_structures(data, scan: dict, registry: Registry) -> list[Span]:
    spans: list[Span] = []
    for fmt, info in scan["formats"].items():
        locator = LOCATORS.get(registry.get(fmt).locator or "")
        if locator is None or not info["headers_valid"]:
            continue
        span = locator(data, info["headers_valid"][0])
        if span is not None:
            spans.append(span)

    if "zip" in scan["formats"] and scan["formats"]["zip"]["trailers"]:
        span = locate_zip(data)
        if span is not None:
            subtype = _zip_subtype(span, registry)
            if subtype:
                span.details["subtype"] = subtype
            spans.append(span)
    return sorted(spans, key=lambda s: (s.start, s.format))


MAX_EMBEDDED_PER_FORMAT = 3


def locate_embedded(data, scan: dict, registry: Registry, spans: list[Span]) -> list[Span]:
    """Complete structures that start where a normal program would not read them.

    They are not owners in the file map (no program opens the file as them);
    the region that holds one says so instead ("contains").
    """
    starts = {s.start for s in spans}
    found = []
    for fmt, info in scan["formats"].items():
        locator = LOCATORS.get(registry.get(fmt).locator or "")
        if locator is None:
            continue
        for offset in info["headers_elsewhere"][:MAX_EMBEDDED_PER_FORMAT]:
            span = locator(data, offset) if offset not in starts else None
            if span is not None and span.complete:
                found.append(span)
    return sorted(found, key=lambda s: (s.start, s.format))


def _mark_contents(regions: list[dict], embedded: list[Span]) -> None:
    for region in regions:
        region["contains"] = [
            {"format": s.format, "start": s.start, "end": s.end}
            for s in embedded
            if region["start"] <= s.start < region["end"]
        ]


def build_regions(data, spans: list[Span]) -> list[dict]:
    size = len(data)
    if size == 0:
        return []
    points = sorted({0, size, *(s.start for s in spans), *(s.end for s in spans)})
    points = [p for p in points if 0 <= p <= size]

    raw: list[tuple[int, int, tuple[str, ...]]] = []
    for a, b in zip(points, points[1:], strict=False):
        owners = tuple(s.format for s in spans if s.start <= a and b <= s.end)
        if raw and raw[-1][2] == owners and raw[-1][1] == a:
            raw[-1] = (raw[-1][0], b, owners)  # merge neighbours with the same owners
        else:
            raw.append((a, b, owners))

    first_start = min((s.start for s in spans), default=size)
    last_end = max((s.end for s in spans), default=0)
    regions = []
    for a, b, owners in raw:
        chunk = data[a:b]
        if len(owners) > 1:
            kind = "overlap"
        elif owners:
            kind = "structure"
        elif len(chunk) <= PADDING_LIMIT and set(chunk) <= PADDING_BYTES:
            kind = "padding"
        elif not spans:
            kind = "unclaimed"
        elif b <= first_start:
            kind = "prepended"
        elif a >= last_end:
            kind = "appended"
        else:
            kind = "gap"
        regions.append(
            {
                "start": a,
                "end": b,  # exclusive
                "size": b - a,
                "kind": kind,
                "owners": list(owners),
                "entropy": round(shannon(chunk), 3),
            }
        )
    return regions


def _bytes_text(region: dict) -> str:
    return f"bytes {region['start']:,}–{region['end'] - 1:,}"


def _findings(spans: list[Span], regions: list[dict], scan: dict, registry: Registry) -> list[dict]:
    findings = []

    def add(code, severity, message):
        findings.append({"code": code, "severity": severity, "message": message})

    def name(fmt):
        return registry.get(fmt).name

    complete = [s for s in spans if s.complete]
    separate = [
        s
        for s in complete
        if not any(registry.related(s.format, o.format) for o in complete if o is not s)
    ]
    if len(separate) >= 2:
        parts = " and ".join(
            f"{name(s.format)} (bytes {s.start:,}–{s.end - 1:,})" for s in separate
        )
        add(
            "multiple_structures",
            "high",
            f"The file contains {len(separate)} complete, separate structures: {parts}. "
            "The parser checks in the next stage confirm whether each one really opens.",
        )

    ends_of = {s.end: s for s in spans}
    for region in regions:
        kind, where = region["kind"], _bytes_text(region)
        strength = "random-looking (compressed or encrypted)" if region["entropy"] >= 7.5 else ""
        detail = f"entropy {region['entropy']:.2f}" + (f", {strength}" if strength else "")
        inside = region.get("contains") or []
        if inside and kind in ("appended", "prepended", "gap"):
            detail += "; it contains " + ", ".join(
                f"a complete {name(c['format'])} at bytes {c['start']:,}–{c['end'] - 1:,}"
                for c in inside
            )
        if kind == "appended":
            before = ends_of.get(region["start"])
            after = (
                f"after the end of the {name(before.format)}"
                if before
                else "after the last structure"
            )
            add(
                "appended_data",
                "medium",
                f"{region['size']:,} bytes {after} ({where}, {detail}). "
                "The format does not need this data, so a normal program ignores it.",
            )
        elif kind == "prepended":
            add(
                "prepended_data",
                "medium",
                f"{region['size']:,} bytes come before the first structure ({where}, {detail}).",
            )
        elif kind == "gap":
            add(
                "unexplained_gap",
                "low",
                f"{region['size']:,} bytes belong to no structure ({where}).",
            )
        elif kind == "overlap":
            owners = " and ".join(name(f) for f in region["owners"])
            add("overlapping_structures", "high", f"{owners} claim the same bytes ({where}).")

    for span in spans:
        if not span.complete:
            problems = "; ".join(span.problems) or "structure incomplete"
            add(
                "incomplete_structure",
                "low",
                f"The {name(span.format)} structure is incomplete: {problems}.",
            )
        elif span.problems:
            add("structure_warning", "low", f"{name(span.format)}: {'; '.join(span.problems)}.")

    starts = {s.start for s in spans}
    for fmt, info in scan["formats"].items():
        for offset in info["headers_elsewhere"][:3]:
            if offset not in starts:
                add(
                    "embedded_signature",
                    "info",
                    f"A {name(fmt)} header appears inside the file at byte {offset:,}, "
                    "where a normal program would not read it (possibly embedded data).",
                )

    if scan["truncated"]:
        add(
            "many_signatures",
            "medium",
            "The file contains an unusually large number of format signatures; counting stopped "
            "at the limit. Normal files never look like this.",
        )
    if not spans:
        add("no_structure", "info", "No supported format structure was found in the file.")
    return findings


def analyse_structure(data, registry: Registry | None = None) -> dict:
    registry = registry or load_registry()
    scan = scan_bytes(data, registry)
    spans = locate_structures(data, scan, registry)
    regions = build_regions(data, spans)
    embedded = locate_embedded(data, scan, registry, spans)
    _mark_contents(regions, embedded)
    return {
        "size": len(data),
        "scan": {
            "leading_format": scan["leading_format"],
            "candidate_formats": scan["candidate_formats"],
            "formats": scan["formats"],
            "hits": scan["hits"][:MAX_HITS_REPORTED],
            "hits_total": len(scan["hits"]),
            "truncated": scan["truncated"],
        },
        "structures": [asdict(s) for s in spans],
        "embedded": [asdict(s) for s in embedded],
        "regions": regions,
        "entropy": {"whole": round(shannon(data), 3), "profile": profile(data)},
        "findings": _findings(spans, regions, scan, registry),
        "registry": registry.digest,
    }


def analyse_file(path: str | Path) -> dict:
    with open(path, "rb") as handle:
        if Path(path).stat().st_size == 0:
            return analyse_structure(b"")
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return analyse_structure(data)
