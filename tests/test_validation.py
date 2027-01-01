import io
import zipfile

import pytest
from PIL import Image

from polyshield.engine.identify import identify
from polyshield.engine.structure import analyse_file
from polyshield.engine.validation import validate_file
from polyshield.engine.validators import validate, validate_image
from tests import samples

MARKERS = {"ooxml": ("[Content_Types].xml",)}
BUILDERS = {
    "jpeg": samples.jpeg,
    "png": samples.png,
    "gif": samples.gif,
    "pdf": samples.pdf,
    "zip": samples.zip_archive,
    "pe": samples.pe,
}


def pipeline(tmp_path, data, ext, mime=None):
    """Run identify + static + validate the way the pipeline does."""
    path = tmp_path / f"sample{ext}"
    path.write_bytes(data)
    previous = {"identify": identify(str(path), ext, mime), "static": analyse_file(path)}
    return validate_file(path, previous)


def codes(result):
    return [f["code"] for f in result["findings"]]


# --- Each parser on its own format, and on the others ----------------------------


@pytest.mark.parametrize("fmt", sorted(BUILDERS))
def test_each_parser_accepts_its_own_format_cleanly(fmt):
    result = validate(BUILDERS[fmt](), fmt, MARKERS)
    assert result["accepted"] and result["clean"], result


@pytest.mark.parametrize("fmt", sorted(BUILDERS))
@pytest.mark.parametrize("other", sorted(BUILDERS))
def test_parsers_refuse_other_formats(fmt, other):
    if fmt == other:
        return
    assert validate(BUILDERS[other](), fmt, MARKERS)["accepted"] is False


def test_docx_opens_as_zip_and_is_recognised():
    result = validate(samples.docx(), "zip", MARKERS)
    assert result["accepted"] and result["details"]["subtype"] == "ooxml"


# --- Damaged files -----------------------------------------------------------------


def test_jpeg_cut_in_its_image_data_opens_only_when_damage_is_tolerated():
    buffer = io.BytesIO()
    Image.new("RGB", (400, 300), (10, 120, 200)).save(buffer, "JPEG", quality=95)
    data = buffer.getvalue()
    result = validate(data[: len(data) * 2 // 3], "jpeg")
    assert result["accepted"] and not result["clean"]
    assert "damage is tolerated" in result["warnings"][0]


def test_pdf_with_broken_cross_reference_opens_only_after_repair():
    result = validate(samples.pdf().replace(b"xref", b"xraf"), "pdf")
    assert result["accepted"] and not result["clean"]
    assert "repair" in result["warnings"][0]


def test_zip_with_corrupted_data_is_accepted_but_not_clean():
    data = bytearray(samples.zip_archive())
    data[40] ^= 0xFF  # damage the compressed data of the first member
    result = validate(bytes(data), "zip")
    assert result["accepted"] and not result["clean"]


def test_errors_never_reveal_server_paths(tmp_path):
    quarantine = tmp_path / "quarantine" / "ab"
    quarantine.mkdir(parents=True)
    path = quarantine / "abcdef"
    path.write_bytes(b"not an image at all")
    result = validate(str(path), "png")
    assert not result["accepted"]
    assert "quarantine" not in result["errors"][0] and str(tmp_path) not in result["errors"][0]


# --- Safety limits ------------------------------------------------------------------


def test_zip_bomb_is_not_decompressed():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("zeros.bin", b"\x00" * (30 * 1024 * 1024))
    result = validate(buffer.getvalue(), "zip")
    assert result["accepted"]
    assert "possible zip bomb" in result["warnings"][0]


def test_zip_slip_names_are_flagged():
    result = validate(samples.zip_archive({"../../etc/evil.txt": "x"}), "zip")
    assert "escape the extraction folder" in result["warnings"][0]


def test_huge_image_is_refused():
    result = validate_image(samples.png(size=(500, 500)), "png", max_pixels=10_000)
    assert not result["accepted"]
    assert "too large to decode safely" in result["errors"][0]


# --- The whole stage: polyglots, hidden and embedded data ---------------------------


def test_honest_file_checks_only_its_own_parser(tmp_path):
    result = pipeline(tmp_path, samples.png(), ".png", "image/png")
    assert list(result["checked"]) == ["png"]
    assert result["accepted_clean"] == ["png"] and result["findings"] == []


@pytest.mark.parametrize(
    ("front", "back", "ext"),
    [
        (samples.jpeg, samples.zip_archive, ".jpg"),  # the classic picture + archive
        (samples.jpeg, samples.pdf, ".jpg"),  # PDF header within 1024 bytes
        (samples.pe, samples.zip_archive, ".exe"),  # like a self-extracting installer
        (samples.gif, samples.zip_archive, ".gif"),
    ],
)
def test_two_parsers_accept_a_polyglot(tmp_path, front, back, ext):
    result = pipeline(tmp_path, front() + back(), ext)
    assert len(result["accepted_clean"]) == 2
    assert all(item["accepted"] for item in result["carved"])


def test_pdf_far_behind_junk_opens_only_after_repair(tmp_path):
    result = pipeline(
        tmp_path, samples.random_bytes(3000) + samples.pdf(), ".pdf", "application/pdf"
    )
    assert result["accepted"] == ["pdf"] and result["accepted_clean"] == []
    assert "opens_only_with_repairs" in codes(result)
    assert result["embedded"][0]["accepted"]  # the PDF itself is fine when cut out


def test_png_stored_inside_a_pdf_is_embedded_not_a_polyglot(tmp_path):
    pdf = samples.pdf()
    result = pipeline(tmp_path, pdf[:-6] + samples.png() + b"\n%%EOF\n", ".pdf")
    assert result["accepted_clean"] == ["pdf"]  # only the PDF opens the file as a whole
    assert [e["format"] for e in result["embedded"] if e["accepted"]] == ["png"]
    assert "embedded_valid_file" in codes(result)


def test_renamed_executable(tmp_path):
    result = pipeline(tmp_path, samples.pe(), ".jpg", "image/jpeg")
    assert result["accepted"] == ["pe"]
    assert "claimed_format_refused" in codes(result)


# --- In the pipeline ------------------------------------------------------------------


def test_upload_runs_the_parsers(client, verified_user):
    data = samples.jpeg() + samples.zip_archive()
    response = client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(data), "photo.jpg", "image/jpeg")},
        content_type="multipart/form-data",
    )
    detail = client.get(response.get_json()["url"]).get_json()
    stages = {s["stage"]: s for s in detail["stages"]}
    assert stages["validate"]["result"]["accepted_clean"] == ["jpeg", "zip"]

    page = client.get(f"/analyses/{detail['id']}").get_data(as_text=True)
    assert "Parser checks" in page and "zipfile" in page
