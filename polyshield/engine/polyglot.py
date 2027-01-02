"""Polyglot decision: is this one file that is also a second, different file?

This stage does not read the file. It reads the evidence the earlier stages
collected (identify, static, validate) and applies fixed rules, so every
label can be explained by pointing at that evidence.

The key idea
  A file is a polyglot when two *real parsers* both accept the *whole file*,
  exactly as uploaded, as two formats where neither is built on the other.
  JPEG + ZIP counts. DOCX + ZIP does not: a DOCX is a ZIP by design.
  Only the whole-file check counts, because that is what a real program sees
  when a user opens the file.

The labels, strongest first
  confirmed     two unrelated formats, and both parsers accept the file cleanly
  likely        two unrelated formats, but at least one parser had to repair
                or tolerate damage to open it (most programs still would)
  possible      one format is accepted, and there is real evidence of a second
                unrelated format (a valid file cut out of the hidden part, or
                a header/structure in a valid position) that no parser
                accepts for the whole file
  embedded      not a polyglot: a complete, valid file of another format is
                stored *inside* this one (e.g. a PNG in a PDF), where a normal
                program does not read it as a second interpretation
  uncertain     the rules cannot decide: no supported format is accepted, or
                the evidence from the earlier stages is missing
  not detected  exactly one interpretation; nothing points to a second one

A hidden program gets its own warning: a complete, valid Windows executable
inside a photo or a PDF is not a polyglot (Windows only runs an EXE that
starts at byte 0), but a file used to smuggle a program past a filter often
looks exactly like that. Inside an archive or an installer it is normal.

Polyglot and type mismatch are reported separately: an .exe renamed to .jpg
is a mismatch (a false claim) but not a polyglot (only one format is real).
Polyglot is also not the same as malicious: a self-extracting installer is a
PE + ZIP polyglot by design. The risk stages decide what is harmful.
"""

from polyshield.registry import Registry, load_registry

RULES_VERSION = 1

CONFIRMED = "confirmed"
LIKELY = "likely"
POSSIBLE = "possible"
EMBEDDED = "embedded"
UNCERTAIN = "uncertain"
NOT_DETECTED = "not_detected"

LABELS = [CONFIRMED, LIKELY, POSSIBLE, EMBEDDED, UNCERTAIN, NOT_DETECTED]

# is_polyglot: yes, no, or "cannot say" (None).
IS_POLYGLOT = {
    CONFIRMED: True,
    LIKELY: True,
    POSSIBLE: None,
    EMBEDDED: False,
    UNCERTAIN: None,
    NOT_DETECTED: False,
}

SEVERITY = {
    CONFIRMED: "high",
    LIKELY: "high",
    POSSIBLE: "medium",
    EMBEDDED: "info",
    UNCERTAIN: "low",
    NOT_DETECTED: "info",
}

# Reasons that come from the content. "claimed by the upload" is not one:
# a false claim is a type mismatch, not evidence of a second format.
CONTENT_REASONS = ("structure found in the file map", "header in a valid position")

REQUIRED_STAGES = ("identify", "static", "validate")


def _unrelated_pairs(formats: list[str], registry: Registry) -> list[tuple[str, str]]:
    pairs = []
    for i, a in enumerate(formats):
        for b in formats[i + 1 :]:
            if not registry.related(a, b):
                pairs.append((a, b))
    return pairs


def _span(item: dict) -> str:
    return f"bytes {item['start']:,}–{item['end'] - 1:,}"


def decide(previous: dict, registry: Registry | None = None) -> dict:
    registry = registry or load_registry()

    def name(fmt: str) -> str:
        return registry.get(fmt).name

    reasons: list[str] = []
    identify = previous.get("identify") or {}
    static = previous.get("static") or {}
    validate = previous.get("validate") or {}

    missing = [stage for stage in REQUIRED_STAGES if not previous.get(stage)]
    whole = validate.get("whole_file") or {}
    accepted = sorted(validate.get("accepted") or [])
    clean = set(validate.get("accepted_clean") or [])

    # The ZIP parser also names ZIP-based formats (DOCX, JAR...). Report the
    # specific one, because that decides which program opens the file.
    def specific(fmt: str) -> str:
        subtype = (whole.get(fmt) or {}).get("details", {}).get("subtype")
        return subtype if subtype and subtype in registry.formats else fmt

    interpretations = [
        {
            "format": specific(fmt),
            "base": fmt,
            "name": name(specific(fmt)),
            "clean": fmt in clean,
            "parser": (whole.get(fmt) or {}).get("parser"),
        }
        for fmt in accepted
    ]

    hidden = [
        item
        for item in validate.get("carved") or []
        if item.get("accepted")
        and item["format"] not in accepted
        and all(not registry.related(item["format"], fmt) for fmt in accepted)
    ]
    inside = [
        item
        for item in validate.get("embedded") or []
        if item.get("accepted") and all(item["format"] != fmt for fmt in accepted)
    ]
    same_format_inside = [
        item
        for item in validate.get("embedded") or []
        if item.get("accepted") and item["format"] in accepted
    ]

    # Evidence from the content for a format no parser accepts as the whole file.
    refused_with_evidence = []
    for fmt, why in (validate.get("checked") or {}).items():
        if fmt in accepted or any(registry.related(fmt, other) for other in accepted):
            continue
        content = [w for w in why if w in CONTENT_REASONS]
        if content:
            refused_with_evidence.append((fmt, content))

    pairs = _unrelated_pairs(accepted, registry)

    # ---------------- the rules, in order ----------------
    if missing:
        label = UNCERTAIN
        reasons.append(
            f"The evidence from the {', '.join(missing)} stage(s) is missing, so no decision "
            "can be made."
        )
    elif pairs:
        a, b = pairs[0]
        both_clean = all(fmt in clean for pair in pairs for fmt in pair)
        label = CONFIRMED if both_clean else LIKELY
        names = " and ".join(item["name"] for item in interpretations)
        unrelated = (
            "These formats are unrelated: neither is built on the other."
            if len(interpretations) == 2
            else f"{name(a)} and {name(b)} are unrelated: neither is built on the other."
        )
        reasons.append(
            f"Real parsers accept the whole file, exactly as uploaded, as {names}. {unrelated}"
        )
        if not both_clean:
            repaired = [name(fmt) for pair in pairs for fmt in pair if fmt not in clean]
            reasons.append(
                f"{', '.join(dict.fromkeys(repaired))}: the parser had to repair or tolerate "
                "damage, so some strict programs may refuse that interpretation."
            )
    elif accepted and hidden:
        label = POSSIBLE
        for item in hidden:
            reasons.append(
                f"A valid {name(item['format'])} sits at {_span(item)}, but no "
                f"{name(item['format'])} parser accepts the file as a whole. A more lenient "
                "program, or a small change to the file, could expose it."
            )
    elif accepted and refused_with_evidence:
        label = POSSIBLE
        for fmt, why in refused_with_evidence:
            problem = ((whole.get(fmt) or {}).get("errors") or ["it was refused"])[0]
            reasons.append(
                f"The file contains {name(fmt)} evidence ({'; '.join(why)}), but the parser "
                f"refuses it as {name(fmt)}: {problem}."
            )
    elif accepted and inside:
        label = EMBEDDED
        for item in inside:
            reasons.append(
                f"A complete, valid {name(item['format'])} is stored inside the file at "
                f"{_span(item)}. Normal programs read it as part of the outer file, not as a "
                "second interpretation, so this is not counted as a polyglot."
            )
    elif not accepted:
        label = UNCERTAIN
        if whole:
            tried = ", ".join(name(fmt) for fmt in sorted(whole))
            reasons.append(
                f"No parser accepts the file (tried: {tried}). It may be damaged, or a format "
                "Polyshield does not support."
            )
        else:
            reasons.append("The file does not look like any format Polyshield supports.")
    else:
        label = NOT_DETECTED
        reasons.append(
            f"Only one interpretation is accepted: {interpretations[0]['name']}. Nothing in the "
            "file points to a second, unrelated format."
        )

    # Leftover data with nothing recognisable in it (a region holding a complete
    # file is already explained by the reasons above).
    extra = [
        r
        for r in static.get("regions") or []
        if r["kind"] in ("appended", "prepended") and not r.get("contains")
    ]
    if extra and label == NOT_DETECTED:
        reasons.append(
            "The file does carry extra data that its format does not need (see File map), but no "
            "parser accepts it as a supported format, so it is reported there, not as a polyglot."
        )
    if same_format_inside and label in (NOT_DETECTED, EMBEDDED):
        examples = {
            "image": "a photo's preview thumbnail",
            "executable": "a program bundled by an installer",
        }
        for fmt in sorted({item["format"] for item in same_format_inside}):
            example = examples.get(registry.get(fmt).family, "an attached copy")
            reasons.append(
                f"It also contains a smaller {name(fmt)} of the same format inside "
                f"(for example {example}), which is common."
            )

    # Type mismatch: reported next to the label, never mixed into it.
    claimed = (identify.get("declared") or {}).get("formats_by_extension", []) + (
        identify.get("declared") or {}
    ).get("formats_by_mime", [])
    mismatch = identify.get("agreement") == "mismatch"
    claim_matches = [
        item["format"]
        for item in interpretations
        if any(registry.related(c, item["format"]) for c in claimed)
    ]

    result = {
        "label": label,
        "is_polyglot": IS_POLYGLOT[label],
        "interpretations": interpretations,
        "formats": [item["format"] for item in interpretations],
        "reasons": reasons,
        "claim": {
            "claimed": list(dict.fromkeys(claimed)),
            "type_mismatch": mismatch,
            "claim_is_an_interpretation": bool(claim_matches),
        },
        "evidence": {
            "hidden_valid": [{k: i[k] for k in ("format", "start", "end")} for i in hidden],
            "embedded_valid": [{k: i[k] for k in ("format", "start", "end")} for i in inside],
            "refused_with_evidence": [fmt for fmt, _ in refused_with_evidence],
            "structures": len(static.get("structures") or []),
        },
        "findings": [_finding(label, reasons)],
        "rules_version": RULES_VERSION,
        "registry": registry.digest,
    }
    others = [item["name"] for item in interpretations if item["format"] not in claim_matches]
    if label in (CONFIRMED, LIKELY) and claim_matches and others:
        result["findings"].append(
            {
                "code": "claim_hides_second_format",
                "severity": "medium",
                "message": f"The file honestly claims to be {name(claim_matches[0])}, so a check "
                f"that trusts the claim would pass it and miss the {', '.join(others)} inside.",
            }
        )
    result["findings"].extend(_hidden_programs(inside, accepted, registry))
    return result


# Outer formats that carry programs as a normal part of their job.
CARRIER_FAMILIES = {"archive", "executable"}


def _hidden_programs(inside: list[dict], accepted: list[str], registry: Registry) -> list[dict]:
    programs = [i for i in inside if registry.get(i["format"]).family == "executable"]
    if not programs:
        return []
    normal = bool(accepted) and all(
        registry.get(fmt).family in CARRIER_FAMILIES for fmt in accepted
    )
    places = ", ".join(_span(item) for item in programs)
    if normal:
        return [
            {
                "code": "hidden_executable",
                "severity": "info",
                "message": f"A complete Windows program is stored inside ({places}). Archives and "
                "installers often carry programs, so on its own this is normal.",
            }
        ]
    outer = " / ".join(registry.get(fmt).name for fmt in accepted) or "the file"
    return [
        {
            "code": "hidden_executable",
            "severity": "high",
            "message": f"A complete, valid Windows program is hidden inside this {outer} "
            f"({places}). Opening the file does not run it, but this is a common way to "
            "smuggle a program past upload filters: other malware can cut it out and run it.",
        }
    ]


def _finding(label: str, reasons: list[str]) -> dict:
    titles = {
        CONFIRMED: "Polyglot confirmed",
        LIKELY: "Polyglot likely",
        POSSIBLE: "Possible polyglot",
        EMBEDDED: "Embedded file (not a polyglot)",
        UNCERTAIN: "Polyglot status uncertain",
        NOT_DETECTED: "No polyglot detected",
    }
    return {
        "code": f"polyglot_{label}",
        "severity": SEVERITY[label],
        "message": f"{titles[label]}. {reasons[0]}",
    }
