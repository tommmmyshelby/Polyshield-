"""Cleaning what the uploader *claims* about a file.

The filename, extension and MIME type come from the user's browser, so they
can be anything. They are kept only as evidence (Polyshield compares them with
what the file really is) and are never used to name or locate the file.
"""

import unicodedata

MAX_FILENAME_LENGTH = 255
MAX_EXTENSION_LENGTH = 32
MAX_MIME_LENGTH = 128


def clean_filename(raw: str | None) -> str:
    """A safe display name: last path part only, no control characters, limited length."""
    name = unicodedata.normalize("NFC", raw or "")
    name = name.replace("\\", "/").rsplit("/", 1)[-1]  # drop any folder parts
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C")  # no control chars
    name = name.strip().strip(".") or "unnamed"
    return name[:MAX_FILENAME_LENGTH]


def declared_extension(filename: str) -> str | None:
    """The extension the uploader used, e.g. ".jpg" (lower case), or None."""
    if "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[1].lower()
    if not ext or len(ext) > MAX_EXTENSION_LENGTH - 1 or not ext.isalnum():
        return None
    return f".{ext}"


def declared_mime(raw: str | None) -> str | None:
    """The MIME type the browser sent, lower case and length-limited, or None."""
    if not raw:
        return None
    value = raw.split(";", 1)[0].strip().lower()
    if not value or any(ch.isspace() for ch in value):
        return None
    return value[:MAX_MIME_LENGTH]
