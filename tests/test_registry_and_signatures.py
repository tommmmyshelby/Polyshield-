import io
import time
import zipfile

import pytest

from polyshield.engine.signatures import (
    MAX_HITS_PER_SIGNATURE,
    find_embedded_pe,
    scan_bytes,
    scan_file,
)
from polyshield.registry import RegistryError, load_registry, parse_registry
from tests import samples

# --- Small, hand-made samples (no real files needed) -----------------------------

JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x11" * 200 + b"\xff\xd9"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x22" * 100 + b"IEND\xaeB`\x82"
GIF = b"GIF89a" + b"\x33" * 100 + b";"
PDF = b"%PDF-1.7\n" + b"1 0 obj << >> endobj\n" * 5 + b"%%EOF\n"
PE = b"MZ" + b"\x00" * 58 + b"\x80\x00\x00\x00" + b"\x00" * 64 + b"PE\x00\x00" + b"\x00" * 100


def make_zip(names=("hello.txt",)) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "hello polyshield")
    return buffer.getvalue()


# --- The registry ------------------------------------------------------------------


def test_registry_loads_with_all_core_formats():
    registry = load_registry()
    assert {"pdf", "jpeg", "png", "gif", "zip", "pe"} <= set(registry.formats)
    assert len(registry.digest) == 12


def test_built_on_relations():
    registry = load_registry()
    assert registry.base_of("ooxml") == "zip"
    assert registry.related("ooxml", "zip")  # a DOCX opening as ZIP is normal
    assert not registry.related("jpeg", "png")  # two image formats CAN form a polyglot
    assert not registry.related("jpeg", "zip")


def test_lookup_by_claim():
    registry = load_registry()
    assert [f.id for f in registry.by_extension(".JPG")] == ["jpeg"]
    assert [f.id for f in registry.by_extension(".docx")] == ["ooxml"]
    assert [f.id for f in registry.by_mime("application/pdf")] == ["pdf"]
    assert registry.by_extension(None) == []


VALID_ENTRY = """
version: 1
formats:
  - id: demo
    name: Demo
    family: image
    signatures:
      - {hex: "DE AD BE EF", role: header, where: start}
"""


def test_a_correct_small_registry_parses():
    registry = parse_registry(VALID_ENTRY)
    assert registry.get("demo").signatures[0].pattern == b"\xde\xad\xbe\xef"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (("family: image", "family: music"), "family must be"),
        (("DE AD BE EF", "ZZ"), "invalid hex"),
        (("role: header", "role: middle"), "role must be"),
        (("where: start", "where: somewhere"), "where must be"),
        (("name: Demo", "name: Demo\n    colour: red"), "unknown field"),
        (("DE AD BE EF\", role: header, where: start", "4D 5A\", role: header, where: anywhere"),
         "occur by chance"),
        (("version: 1", "version: 2"), "version: 1"),
        (("name: Demo", "name: Demo\n    built_on: nothing"), "does not exist"),
        (("name: Demo", "name: Demo\n    parser: magic8ball"), "unknown parser"),
    ],
)  # fmt: skip
def test_registry_mistakes_are_caught(change, message):
    old, new = change
    with pytest.raises(RegistryError, match=message):
        parse_registry(VALID_ENTRY.replace(old, new))


def test_duplicate_format_ids_are_caught():
    text = VALID_ENTRY + VALID_ENTRY.split("formats:\n")[1]
    with pytest.raises(RegistryError, match="defined twice"):
        parse_registry(text)


# --- The signature scanner ---------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "expected"),
    [(JPEG, "jpeg"), (PNG, "png"), (GIF, "gif"), (PDF, "pdf"), (make_zip(), "zip"), (PE, "pe")],
)
def test_each_format_is_found_at_the_start(data, expected):
    result = scan_bytes(data)
    assert result["leading_format"] == expected
    assert expected in result["candidate_formats"]


def test_jpeg_with_zip_appended_shows_both(tmp_path):
    archive = make_zip()
    sample = tmp_path / "photo.jpg"
    sample.write_bytes(JPEG + archive)

    result = scan_file(sample)
    assert result["leading_format"] == "jpeg"
    assert result["candidate_formats"] == ["jpeg", "zip"]
    zip_info = result["formats"]["zip"]
    assert zip_info["headers_valid"][0] == len(JPEG)  # the ZIP starts right after the picture
    assert zip_info["trailers"]  # end-of-central-directory record found


def test_pdf_header_is_valid_within_1024_bytes_only():
    near = scan_bytes(JPEG + PDF)  # %PDF- at about byte 215: readers accept it
    assert near["formats"]["pdf"]["headers_valid"] == [len(JPEG)]
    assert "pdf" in near["candidate_formats"]

    far = scan_bytes(b"\x00" * 5000 + PDF)  # %PDF- at byte 5000: too late for readers
    assert far["formats"]["pdf"]["headers_valid"] == []
    assert far["formats"]["pdf"]["headers_elsewhere"] == [5000]
    assert "pdf" not in far["candidate_formats"]


def test_png_header_inside_another_file_is_reported_as_elsewhere():
    result = scan_bytes(PDF + PNG)
    assert result["formats"]["png"]["headers_elsewhere"] == [len(PDF)]
    assert "png" not in result["candidate_formats"]


def test_short_signatures_are_not_reported_in_the_middle():
    result = scan_bytes(b"data " + b"MZ" * 50 + b"\xff\xd8\xff" * 10)
    assert "pe" not in result["formats"]
    assert "jpeg" not in result["formats"]


def test_hits_are_capped():
    result = scan_bytes(b"PK\x03\x04" * 5000)
    assert result["truncated"] is True
    zip_headers = result["formats"]["zip"]["headers_valid"]
    assert len(zip_headers) == MAX_HITS_PER_SIGNATURE


def test_empty_file(tmp_path):
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    result = scan_file(empty)
    assert result["hits"] == [] and result["leading_format"] is None


def test_a_50_mb_file_is_scanned_quickly(tmp_path):
    big = tmp_path / "big.bin"
    block = bytes(range(256)) * 4096  # 1 MB with no real signatures
    big.write_bytes(JPEG + block * 50)
    started = time.perf_counter()
    result = scan_file(big)
    assert result["leading_format"] == "jpeg"
    assert time.perf_counter() - started < 10


# --- Windows programs hidden anywhere ("MZ" + pointer + "PE\0\0") -----------------


def test_hidden_executable_is_found_anywhere():
    photo = samples.jpeg()
    offsets, capped = find_embedded_pe(photo + samples.pe() + b"tail")
    assert offsets == [len(photo)] and not capped
    scan = scan_bytes(photo + samples.pe())
    assert scan["formats"]["pe"]["headers_elsewhere"] == [len(photo)]
    assert scan["leading_format"] == "jpeg"


def test_executable_at_byte_zero_is_not_reported_as_hidden():
    assert find_embedded_pe(samples.pe()) == ([], False)
    assert scan_bytes(samples.pe())["formats"]["pe"]["headers_elsewhere"] == []


def test_mz_without_a_matching_pointer_is_ignored():
    # "MZ" and "PE\0\0" both present, but the pointer at +0x3C does not lead there.
    fake = b"x" * 100 + b"MZ" + b"\0" * 200 + b"PE\0\0" + b"y" * 100
    assert find_embedded_pe(fake) == ([], False)
    assert find_embedded_pe(samples.random_bytes(5 * 1024 * 1024)) == ([], False)


def test_file_stuffed_with_pe_markers_is_capped_quickly():
    started = time.perf_counter()
    offsets, capped = find_embedded_pe((b"MZ" + b"PE\0\0" * 40) * 20_000)
    assert capped and offsets == []
    assert time.perf_counter() - started < 5
