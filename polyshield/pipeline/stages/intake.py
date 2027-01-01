"""Intake stage: confirm the stored sample is intact and record basic facts.

It re-hashes the quarantined file and the parent process compares that with
the hash recorded at upload, so a file that was corrupted or swapped on disk
is caught before any analysis trusts it. It also records the first and last
bytes, which later stages and the report use.
"""

import hashlib

CHUNK = 1024 * 1024
PREVIEW_BYTES = 32


def analyse(path: str, context: dict | None = None) -> dict:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        head = handle.read(PREVIEW_BYTES)
        digest.update(head)
        size += len(head)
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
            size += len(chunk)
        handle.seek(max(size - PREVIEW_BYTES, 0))
        tail = handle.read(PREVIEW_BYTES)
    return {
        "size": size,
        "sha256": digest.hexdigest(),
        "head_hex": head.hex(" "),
        "tail_hex": tail.hex(" "),
    }


def check(result: dict, sample: dict) -> str | None:
    """Return an error message if the stored file no longer matches the upload."""
    if result.get("sha256") != sample["sha256"] or result.get("size") != sample["size"]:
        return "Integrity check failed: the stored file does not match the uploaded file."
    return None
