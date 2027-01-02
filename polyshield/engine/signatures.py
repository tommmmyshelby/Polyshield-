"""Signature scanner: find every known format signature in a file, in one pass.

How it works
- All signatures that may appear anywhere are combined into ONE search
  pattern, so the file is read once no matter how many formats exist.
- The search uses a "look-ahead", so overlapping matches are all found.
- The file is memory-mapped (read straight from disk as needed), so a 50 MB
  file is not copied into memory.
- Signatures that are only valid at a fixed place (e.g. "MZ" at byte 0) are
  checked only there; short patterns like that occur by chance elsewhere.
- Hits are capped, so a file stuffed with fake signatures cannot make the
  result huge. The result says when the cap was reached.
- One exception for hidden programs: "MZ" is too short to search for, but a
  real Windows executable also has "PE\0\0" at the place its header points
  to (the number stored at byte 0x3C). "MZ" *plus* a pointer that lands exactly
  on "PE\0\0" almost never happens by chance, so an EXE is found anywhere.

Run by hand on a file:  uv run python -m polyshield.engine.signatures FILE
"""

import json
import mmap
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from polyshield.registry import Registry, Signature, load_registry

MAX_HITS = 1000
MAX_HITS_PER_SIGNATURE = 100

PE_MAGIC = b"PE\x00\x00"
PE_POINTER = 0x3C  # where an EXE stores the offset of its "PE\0\0" header
MIN_PE_HEADER_OFFSET = 64  # the DOS header alone is 64 bytes
MAX_PE_HEADER_OFFSET = 4096  # real executables keep the PE header close to "MZ"
MAX_PE_MAGIC_CHECKED = 200  # stop after this many "PE\0\0" (a file stuffed with them)
MAX_EMBEDDED_PE = 20


@dataclass(frozen=True)
class SignatureHit:
    format: str
    role: str  # header, trailer or structure
    offset: int
    valid_position: bool  # would a real parser accept it here?
    pattern: str  # hex, for the report


def _build_scanner(registry: Registry):
    """One combined regex for every signature that is searched across the file."""
    scanned: dict[bytes, list[Signature]] = defaultdict(list)
    fixed: list[Signature] = []
    for sig in registry.all_signatures():
        if sig.where == "anywhere" or sig.scan_elsewhere:
            scanned[sig.pattern].append(sig)
        else:
            fixed.append(sig)
    # Longer patterns first, so a longer signature wins over a shorter one at the same spot.
    alternatives = b"|".join(re.escape(p) for p in sorted(scanned, key=len, reverse=True))
    regex = re.compile(b"(?=(" + alternatives + b"))", re.DOTALL) if scanned else None
    return regex, scanned, fixed


def find_embedded_pe(data) -> tuple[list[int], bool]:
    """Offsets (other than 0) where a complete-looking Windows executable starts.

    For every "PE\0\0", look back up to 4 KB for an "MZ" whose pointer at
    +0x3C is exactly the distance to that "PE\0\0". Returns (offsets, capped).
    """
    size = len(data)
    found: set[int] = set()
    capped = False
    for checked, match in enumerate(re.finditer(re.escape(PE_MAGIC), data)):
        if checked >= MAX_PE_MAGIC_CHECKED or len(found) >= MAX_EMBEDDED_PE:
            capped = True
            break
        header = match.start()
        lowest = max(0, header - MAX_PE_HEADER_OFFSET)
        end = header - MIN_PE_HEADER_OFFSET + 2  # an "MZ" must start at least 64 bytes before
        while end - 2 >= lowest:
            mz = data.rfind(b"MZ", lowest, end)
            if mz == -1:
                break
            if mz + PE_POINTER + 4 <= size:
                pointer = int.from_bytes(data[mz + PE_POINTER : mz + PE_POINTER + 4], "little")
                if pointer == header - mz and mz != 0:
                    found.add(mz)
            end = mz + 1  # keep looking further back
    return sorted(found), capped


def scan_bytes(data, registry: Registry | None = None) -> dict:
    """Scan a bytes-like object (bytes or an mmap) and summarise the hits."""
    registry = registry or load_registry()
    regex, scanned, fixed = _build_scanner(registry)
    hits: list[SignatureHit] = []
    per_signature: dict[str, int] = defaultdict(int)
    truncated = False

    def add(sig: Signature, offset: int) -> None:
        nonlocal truncated
        if len(hits) >= MAX_HITS or per_signature[sig.label] >= MAX_HITS_PER_SIGNATURE:
            truncated = True
            return
        per_signature[sig.label] += 1
        hits.append(
            SignatureHit(
                sig.format_id, sig.role, offset, sig.valid_at(offset), sig.pattern.hex(" ")
            )
        )

    # Fixed-position signatures: look only where they are valid.
    for sig in fixed:
        if sig.where == "start":
            if data[: len(sig.pattern)] == sig.pattern:
                add(sig, 0)
        else:  # within N bytes
            window = data[: sig.within + len(sig.pattern) - 1]
            start = window.find(sig.pattern)
            if start != -1:
                add(sig, start)

    # Everything else: one pass over the whole file.
    if regex is not None:
        for match in regex.finditer(data):
            if len(hits) >= MAX_HITS:
                truncated = True
                break
            for sig in scanned[match.group(1)]:
                if sig.valid_at(match.start()) or sig.scan_elsewhere:
                    add(sig, match.start())

    # Hidden executables (see the module notes): found by "MZ" + pointer + "PE\0\0".
    if "pe" in registry.formats:
        offsets, capped = find_embedded_pe(data)
        truncated = truncated or capped
        for offset in offsets:
            if len(hits) >= MAX_HITS:
                truncated = True
                break
            hits.append(SignatureHit("pe", "header", offset, False, b"MZ".hex(" ")))

    hits.sort(key=lambda h: (h.offset, h.format, h.role))
    return _summarise(hits, truncated, registry, len(data))


def scan_file(path: str | Path, registry: Registry | None = None) -> dict:
    with open(path, "rb") as handle:
        size = Path(path).stat().st_size
        if size == 0:
            return scan_bytes(b"", registry)
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return scan_bytes(data, registry)


def _summarise(hits: list[SignatureHit], truncated: bool, registry: Registry, size: int) -> dict:
    formats: dict[str, dict] = {}
    for hit in hits:
        entry = formats.setdefault(
            hit.format,
            {"headers_valid": [], "headers_elsewhere": [], "trailers": [], "structures": 0},
        )
        if hit.role == "header":
            entry["headers_valid" if hit.valid_position else "headers_elsewhere"].append(hit.offset)
        elif hit.role == "trailer":
            entry["trailers"].append(hit.offset)
        else:
            entry["structures"] += 1

    leading = [h.format for h in hits if h.role == "header" and h.offset == 0 and h.valid_position]
    return {
        "size": size,
        "registry": registry.digest,
        "hits": [asdict(h) for h in hits],
        "truncated": truncated,
        "formats": formats,
        # The format whose header sits at byte 0 (what simple checkers look at).
        "leading_format": leading[0] if leading else None,
        # Formats with a header where a real parser would accept it.
        "candidate_formats": sorted(f for f, e in formats.items() if e["headers_valid"]),
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m polyshield.engine.signatures FILE")
    result = scan_file(sys.argv[1])
    if len(result["hits"]) > 20:
        result["hits"] = result["hits"][:20] + [f"... {len(result['hits']) - 20} more"]
    print(json.dumps(result, indent=2))
