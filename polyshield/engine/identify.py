"""Identify: what the file claims to be, versus what it looks like.

Four opinions are collected:
  declared  the extension and MIME type sent by the uploader (a claim, not a fact)
  libmagic  the classic signature-based detector (the engine behind `file`)
  magika    Google's deep-learning detector, a completely independent method
  header    Polyshield's own registry: which format's header is where a
            real parser accepts it near the start of the file

They are then compared. Disagreement becomes a *finding* with a severity and
a plain-language message. This stage never decides "polyglot" (that needs
the parser validation of a later stage); it reports what each opinion says
and where they conflict, e.g. an .exe renamed to .jpg.
"""

from dataclasses import dataclass
from functools import cache

from polyshield.engine.signatures import scan_bytes
from polyshield.registry import Registry, load_registry

HEADER_WINDOW = 1024  # bytes read for the header check (PDF headers may sit this far in)
MAGIKA_MIN_SCORE = 0.5  # below this, Magika's answer is reported but not counted as a vote


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # info, low, medium, high
    message: str


# --------------------------------------------------------------------------
# The detectors
# --------------------------------------------------------------------------


@cache
def _magika():
    from magika import Magika  # imported lazily: it loads a neural-network model

    return Magika()


def run_libmagic(path: str, registry: Registry) -> dict:
    try:
        import magic

        mime = magic.from_file(path, mime=True)
        description = magic.from_file(path)
    except Exception as exc:  # libmagic missing or failed: report, do not crash
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
    matches = registry.by_mime(mime)
    return {
        "available": True,
        "mime": mime,
        "description": description[:300],
        "format": matches[0].id if matches else None,
    }


def run_magika(path: str, registry: Registry) -> dict:
    try:
        magika = _magika()
        result = magika.identify_path(path)
        if not result.ok:
            return {"available": False, "error": str(result.status)}
        output = result.output
    except Exception as exc:
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
    spec = registry.by_magika_label(str(output.label))
    return {
        "available": True,
        "label": str(output.label),
        "mime": output.mime_type,
        "description": output.description,
        "score": round(float(result.score), 4),
        "format": spec.id if spec else None,
        "model": magika.get_model_name(),
    }


def run_header_check(path: str, registry: Registry) -> dict:
    with open(path, "rb") as handle:
        head = handle.read(HEADER_WINDOW)
    scan = scan_bytes(head, registry)
    return {
        "format": scan["leading_format"] or (scan["candidate_formats"] or [None])[0],
        "candidates": scan["candidate_formats"],
    }


def declared_formats(extension: str | None, mime: str | None, registry: Registry) -> dict:
    by_ext = [f.id for f in registry.by_extension(extension)]
    by_mime = [f.id for f in registry.by_mime(mime)]
    return {
        "extension": extension,
        "mime": mime,
        "formats_by_extension": by_ext,
        "formats_by_mime": by_mime,
    }


# --------------------------------------------------------------------------
# Comparing the opinions (pure logic, easy to test)
# --------------------------------------------------------------------------


def _most_specific(formats: list[str], registry: Registry) -> str:
    """Among related formats (docx and zip), prefer the more specific one (docx)."""
    return max(formats, key=lambda f: registry.get(f).built_on is not None)


def _names(formats, registry: Registry) -> str:
    return " / ".join(registry.get(f).name for f in formats)


def assess(declared: dict, libmagic: dict, magika: dict, header: dict, registry: Registry) -> dict:
    findings: list[Finding] = []

    votes: dict[str, str] = {}  # detector -> format id
    if libmagic.get("format"):
        votes["libmagic"] = libmagic["format"]
    if magika.get("format") and magika.get("score", 0) >= MAGIKA_MIN_SCORE:
        votes["magika"] = magika["format"]
    if header.get("format"):
        votes["header"] = header["format"]

    # Do the content-based detectors agree with each other (allowing docx ~ zip)?
    content = list(dict.fromkeys(votes.values()))
    groups: list[list[str]] = []
    for fmt in content:
        for group in groups:
            if registry.related(fmt, group[0]):
                group.append(fmt)
                break
        else:
            groups.append([fmt])

    if not groups:
        consensus = None
        findings.append(
            Finding(
                "unrecognised_content",
                "info",
                "None of the detectors recognise the content as a format Polyshield supports.",
            )
        )
    elif len(groups) == 1:
        consensus = _most_specific(groups[0], registry)
    else:
        consensus = None
        opinions = ", ".join(f"{who}: {registry.get(fmt).name}" for who, fmt in votes.items())
        findings.append(
            Finding(
                "detectors_disagree",
                "medium",
                f"The content detectors disagree about what this file is ({opinions}). "
                "That can mean the file is ambiguous or built to look like more than one format.",
            )
        )

    if magika.get("available") and magika.get("score", 1) < MAGIKA_MIN_SCORE:
        findings.append(
            Finding(
                "magika_low_confidence",
                "info",
                f"Magika was unsure (score {magika['score']:.2f}) and its answer was not counted.",
            )
        )

    # Does the claim match the content?
    claimed = list(dict.fromkeys(declared["formats_by_extension"] + declared["formats_by_mime"]))
    if declared["formats_by_extension"] and declared["formats_by_mime"]:
        if not any(
            registry.related(a, b)
            for a in declared["formats_by_extension"]
            for b in declared["formats_by_mime"]
        ):
            findings.append(
                Finding(
                    "claim_inconsistent",
                    "low",
                    f"The extension ({declared['extension']}) and the MIME type "
                    f"({declared['mime']}) claim different formats.",
                )
            )

    if claimed and consensus and not any(registry.related(c, consensus) for c in claimed):
        findings.append(
            Finding(
                "type_mismatch",
                "high",
                f"The file claims to be {_names(claimed, registry)} "
                f"(extension {declared['extension'] or 'none'}, "
                f"MIME {declared['mime'] or 'none'}), "
                f"but its content is {registry.get(consensus).name} according to "
                f"{', '.join(votes)}.",
            )
        )
    elif not claimed and consensus:
        findings.append(
            Finding(
                "no_claim",
                "info",
                f"The file makes no recognised claim, but its content is "
                f"{registry.get(consensus).name}.",
            )
        )

    if (
        len(groups) <= 1
        and claimed
        and consensus
        and any(registry.related(c, consensus) for c in claimed)
    ):
        agreement = "consistent"
    elif any(f.code == "type_mismatch" for f in findings):
        agreement = "mismatch"
    elif len(groups) > 1:
        agreement = "detectors_disagree"
    else:
        agreement = "undetermined"

    return {
        "content_format": consensus,
        "votes": votes,
        "agreement": agreement,
        "findings": [f.__dict__ for f in findings],
    }


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def identify(path: str, declared_ext: str | None, declared_mime: str | None) -> dict:
    registry = load_registry()
    declared = declared_formats(declared_ext, declared_mime, registry)
    libmagic = run_libmagic(path, registry)
    magika = run_magika(path, registry)
    header = run_header_check(path, registry)
    return {
        "declared": declared,
        "libmagic": libmagic,
        "magika": magika,
        "header": header,
        **assess(declared, libmagic, magika, header, registry),
        "registry": registry.digest,
    }
