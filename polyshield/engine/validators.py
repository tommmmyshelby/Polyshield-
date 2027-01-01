"""Parser validation: do real parsers actually accept the file?

Two signatures do not prove a polyglot. The proof is that independent,
widely used parsers each open the file successfully. Each validator gives
the parser the file *exactly as uploaded* (the way a real application would
receive it) and reports one of:

  accepted + clean      opened normally, no repairs needed
  accepted, not clean   opened only by tolerating errors or repairing damage
  not accepted          the parser refused the file

Parsers used
  PDF             pikepdf (the qpdf library)
  JPEG, PNG, GIF  Pillow
  ZIP             Python's zipfile
  PE (.exe/.dll)  pefile

Safety limits (on top of the isolated process's memory/CPU/time limits)
- images larger than MAX_IMAGE_PIXELS are refused (decompression bombs),
- ZIP members are decompressed in memory only (never written to disk), in
  chunks, stopping at MAX_ZIP_BYTES in total or a compression ratio above
  MAX_ZIP_RATIO (zip bombs),
- PDFs are only parsed, never rendered, and nothing they reference is fetched.
"""

import io
import re
import warnings
import zipfile

MAX_IMAGE_PIXELS = 60_000_000  # about 7,700 x 7,700
MAX_ZIP_BYTES = 256 * 1024 * 1024  # total decompressed data checked
MAX_ZIP_RATIO = 200  # a member that expands more than 200x is suspicious
MAX_ZIP_MEMBERS = 2_000
MAX_NAMES = 50
CHUNK = 1024 * 1024

# pefile reports this for small or sparse files; it says nothing about validity.
IGNORED_PE_WARNINGS = ("Byte 0x00 makes up",)


def _result(fmt: str, parser: str) -> dict:
    return {
        "format": fmt,
        "parser": parser,
        "accepted": False,
        "clean": False,
        "details": {},
        "warnings": [],
        "errors": [],
    }


_STREAM_NAME = re.compile(r"<_io\.\w+ name='[^']*'>|'?/[\w./-]*quarantine[\w./-]*'?")


def _error(exc: Exception) -> str:
    """A short error text that never reveals where the sample is stored on the server."""
    return _STREAM_NAME.sub("the file", f"{type(exc).__name__}: {exc}")[:300]


def _open(source):
    """A fresh binary stream for either a path or bytes."""
    return open(source, "rb") if isinstance(source, str) else io.BytesIO(source)


# --------------------------------------------------------------------------
# Images (Pillow)
# --------------------------------------------------------------------------

PILLOW_FORMATS = {"jpeg": "JPEG", "png": "PNG", "gif": "GIF"}


def validate_image(source, fmt: str, max_pixels: int = MAX_IMAGE_PIXELS) -> dict:
    from PIL import Image, ImageFile

    result = _result(fmt, "pillow")
    pillow_format = PILLOW_FORMATS[fmt]
    Image.MAX_IMAGE_PIXELS = max_pixels

    def attempt(tolerate_damage: bool) -> dict:
        ImageFile.LOAD_TRUNCATED_IMAGES = tolerate_damage
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            if not tolerate_damage:
                with _open(source) as stream, Image.open(stream, formats=[pillow_format]) as image:
                    image.verify()  # checks the structure (and PNG checksums)
            with _open(source) as stream, Image.open(stream, formats=[pillow_format]) as image:
                image.load()  # actually decodes the pixels
                frames = getattr(image, "n_frames", 1) if fmt == "gif" else 1
                return {
                    "width": image.width,
                    "height": image.height,
                    "mode": image.mode,
                    "frames": frames,
                }

    try:
        result["details"] = attempt(tolerate_damage=False)
        result["accepted"] = result["clean"] = True
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        result["errors"].append(f"image too large to decode safely: {exc}"[:300])
    except Exception as strict_error:
        try:
            result["details"] = attempt(tolerate_damage=True)
            result["accepted"] = True
            result["warnings"].append(
                f"opens only when damage is tolerated ({_error(strict_error)})"
            )
        except Exception as exc:
            result["errors"].append(_error(exc))
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = False
    return result


# --------------------------------------------------------------------------
# PDF (pikepdf / qpdf)
# --------------------------------------------------------------------------


def validate_pdf(source) -> dict:
    import pikepdf

    result = _result("pdf", "pikepdf")

    def read(pdf) -> dict:
        return {
            "pages": len(pdf.pages),
            "version": pdf.pdf_version,
            "encrypted": pdf.is_encrypted,
        }

    try:
        with _open(source) as stream, pikepdf.open(stream, attempt_recovery=False) as pdf:
            result["details"] = read(pdf)
            result["warnings"] = [w[:200] for w in pdf.get_warnings()[:10]]
        result["accepted"] = result["clean"] = True
    except pikepdf.PasswordError:
        result["accepted"] = True  # a real, encrypted PDF: the structure opened
        result["clean"] = True
        result["details"] = {"encrypted": True, "needs_password": True}
    except Exception as strict_error:
        try:
            with _open(source) as stream, pikepdf.open(stream, attempt_recovery=True) as pdf:
                result["details"] = read(pdf)
                repaired = [w[:200] for w in pdf.get_warnings()[:10]]
            result["accepted"] = True
            result["warnings"] = [f"opens only after repair ({_error(strict_error)})", *repaired]
        except Exception as exc:
            result["errors"].append(_error(exc))
    return result


# --------------------------------------------------------------------------
# ZIP (zipfile)
# --------------------------------------------------------------------------


def validate_zip(source, markers: dict[str, tuple[str, ...]] | None = None) -> dict:
    """markers: {"ooxml": ("[Content_Types].xml",), ...} to recognise ZIP-based formats."""
    result = _result("zip", "zipfile")
    try:
        with _open(source) as stream, zipfile.ZipFile(stream) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            checked, damaged, encrypted, max_ratio = 0, [], 0, 0.0
            for info in infos[:MAX_ZIP_MEMBERS]:
                if info.flag_bits & 0x1:
                    encrypted += 1  # cannot check the data without the password
                    continue
                if info.compress_size:
                    max_ratio = max(max_ratio, info.file_size / info.compress_size)
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > MAX_ZIP_RATIO and info.file_size > CHUNK:
                    result["warnings"].append(
                        f"'{info.filename[:80]}' would expand {ratio:,.0f}x "
                        "(possible zip bomb); not decompressed"
                    )
                    continue
                try:
                    with archive.open(info) as member:  # reading checks the CRC at the end
                        while chunk := member.read(CHUNK):
                            checked += len(chunk)
                            if checked > MAX_ZIP_BYTES:
                                raise OverflowError("decompression limit reached")
                except OverflowError:
                    result["warnings"].append("stopped checking: decompression limit reached")
                    break
                except Exception as exc:
                    damaged.append(f"{info.filename[:80]}: {_error(exc)}")

            unsafe = [
                n
                for n in names
                if n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/")
            ]
            subtype = None
            for fmt, required in (markers or {}).items():
                if set(required) <= set(names):
                    subtype = fmt
                    break

            result["details"] = {
                "entries": len(infos),
                "names": names[:MAX_NAMES],
                "uncompressed_bytes": sum(i.file_size for i in infos),
                "max_ratio": round(max_ratio, 1),
                "encrypted_entries": encrypted,
                "subtype": subtype,
                "comment_bytes": len(archive.comment),
            }
            result["accepted"] = True
            result["clean"] = not damaged
            if damaged:
                result["warnings"].append(
                    f"{len(damaged)} damaged member(s): " + "; ".join(damaged[:3])
                )
            if unsafe:
                result["warnings"].append(
                    "member names that would escape the extraction folder: " + ", ".join(unsafe[:5])
                )
    except Exception as exc:
        result["errors"].append(_error(exc))
    return result


# --------------------------------------------------------------------------
# PE (pefile)
# --------------------------------------------------------------------------


def validate_pe(source) -> dict:
    import pefile

    result = _result("pe", "pefile")
    try:
        if isinstance(source, bytes | bytearray):
            data = bytes(source)
        else:
            with open(source, "rb") as handle:
                data = handle.read()
        pe = pefile.PE(data=data, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                ]
            )
        except Exception as exc:
            result["warnings"].append(f"data directories could not be read ({_error(exc)})")
        problems = [w[:200] for w in pe.get_warnings() if not w.startswith(IGNORED_PE_WARNINGS)]
        overlay = pe.get_overlay_data_start_offset()
        result["details"] = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "kind": "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32",
            "dll": pe.is_dll(),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "sections": [
                {
                    "name": s.Name.rstrip(b"\x00").decode("latin-1"),
                    "raw_size": s.SizeOfRawData,
                    "entropy": round(s.get_entropy(), 3),
                }
                for s in pe.sections[:32]
            ],
            "imported_dlls": len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])),
            "overlay_offset": overlay,
            "overlay_bytes": len(data) - overlay if overlay else 0,
        }
        pe.close()
        result["accepted"] = True
        result["clean"] = not problems
        result["warnings"].extend(problems[:10])
    except Exception as exc:
        result["errors"].append(_error(exc))
    return result


def validate(source, fmt: str, zip_markers=None) -> dict:
    """Validate `source` (a path or bytes) as format `fmt`."""
    if fmt in PILLOW_FORMATS:
        return validate_image(source, fmt)
    if fmt == "pdf":
        return validate_pdf(source)
    if fmt == "zip":
        return validate_zip(source, zip_markers)
    if fmt == "pe":
        return validate_pe(source)
    raise ValueError(f"no validator for format {fmt!r}")
