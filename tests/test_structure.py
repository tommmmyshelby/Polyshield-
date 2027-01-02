import io
import time

import pytest

from polyshield.engine.entropy import WINDOW, profile, shannon
from polyshield.engine.locators import locate_jpeg, locate_pe, locate_png, locate_zip
from polyshield.engine.structure import analyse_file, analyse_structure
from tests import samples


def kinds(result):
    return [(r["kind"], r["owners"]) for r in result["regions"]]


def codes(result):
    return [f["code"] for f in result["findings"]]


# --- Entropy ----------------------------------------------------------------------


def test_entropy_of_known_data():
    assert shannon(b"") == 0
    assert shannon(b"\x00" * 1000) == 0
    assert shannon(bytes(range(256)) * 16) == pytest.approx(8.0)
    assert 3.5 < shannon(b"the quick brown fox jumps over the lazy dog " * 50) < 5
    assert shannon(samples.random_bytes(100_000)) > 7.9


def test_entropy_jump_is_found():
    # Sizes are whole 4 KB windows, so no window is half text and half random.
    text = (b"plain readable text, nothing hidden here. " * 1000)[: 10 * WINDOW]
    result = profile(text + samples.random_bytes(4 * WINDOW) + text)
    assert [jump["offset"] for jump in result["jumps"]] == [10 * WINDOW, 14 * WINDOW]
    assert result["jumps"][0]["to"] > 7.9


# --- Each format maps as one complete structure -------------------------------------


@pytest.mark.parametrize(
    ("builder", "fmt"),
    [
        (samples.jpeg, "jpeg"),
        (samples.png, "png"),
        (samples.gif, "gif"),
        (samples.pdf, "pdf"),
        (samples.zip_archive, "zip"),
        (samples.pe, "pe"),
    ],
)
def test_honest_file_is_one_complete_structure(builder, fmt):
    data = builder()
    result = analyse_structure(data)
    assert kinds(result) == [("structure", [fmt])]
    structure = result["structures"][0]
    assert (structure["start"], structure["end"], structure["complete"]) == (0, len(data), True)
    assert result["findings"] == []


def test_docx_is_recognised_inside_its_zip():
    result = analyse_structure(samples.docx())
    assert result["structures"][0]["details"]["subtype"] == "ooxml"
    assert result["findings"] == []


# --- Hidden and extra data -----------------------------------------------------------


def test_zip_behind_a_jpeg_is_mapped_as_a_second_structure():
    jpeg, archive = samples.jpeg(), samples.zip_archive()
    result = analyse_structure(jpeg + archive)
    assert kinds(result) == [("structure", ["jpeg"]), ("structure", ["zip"])]
    assert result["regions"][1]["start"] == len(jpeg)
    assert result["structures"][1]["details"]["prefix_bytes"] == len(jpeg)
    assert codes(result) == ["multiple_structures"]


def test_junk_after_a_picture_is_appended_data():
    result = analyse_structure(samples.jpeg() + samples.random_bytes(3000))
    assert kinds(result)[-1] == ("appended", [])
    finding = result["findings"][0]
    assert finding["code"] == "appended_data"
    assert "after the end of the JPEG image" in finding["message"]
    assert "random-looking" in finding["message"]


def test_data_before_a_pdf_is_prepended():
    result = analyse_structure(samples.random_bytes(300) + samples.pdf())
    assert kinds(result)[0] == ("prepended", [])
    assert codes(result) == ["prepended_data"]


def test_a_little_padding_is_not_reported():
    result = analyse_structure(samples.png() + b"\x00" * 64)
    assert kinds(result)[-1] == ("padding", [])
    assert result["findings"] == []


def test_self_extracting_style_program_plus_zip():
    result = analyse_structure(samples.pe() + samples.zip_archive())
    assert kinds(result) == [("structure", ["pe"]), ("structure", ["zip"])]
    assert "multiple_structures" in codes(result)


def test_header_inside_another_format_is_noted():
    pdf = samples.pdf()
    result = analyse_structure(pdf[:-6] + samples.png() + b"\n%%EOF\n")
    assert "embedded_signature" in codes(result)


def test_pdf_incremental_updates_are_counted():
    result = analyse_structure(samples.pdf() + b"% update\n%%EOF\n")
    assert result["structures"][0]["details"]["revisions"] == 2
    assert result["findings"] == []


# --- Broken and hostile input ----------------------------------------------------------


def test_cut_off_jpeg_is_incomplete_not_an_error():
    data = samples.jpeg()
    result = analyse_structure(data[: len(data) // 2])
    assert result["structures"][0]["complete"] is False
    assert "incomplete_structure" in codes(result)


@pytest.mark.parametrize(
    "data",
    [
        b"\xff\xd8\xff" + b"\xff" * 5000,  # endless fill bytes
        b"\xff\xd8\xff\xe0\xff\xff",  # segment length far past the end
        b"\x89PNG\r\n\x1a\n" + b"\xff\xff\xff\xff" + b"IHDR",  # chunk of 4 GB
        b"PK\x05\x06" + b"\xff" * 18,  # end record pointing nowhere
        b"MZ" + b"\x00" * 58 + b"\xff\xff\xff\x7f",  # PE header offset far away
        b"GIF89a" + b"\x00" * 7 + b"\x2c" * 50,  # broken image blocks
    ],
)
def test_malformed_structures_never_crash(data):
    analyse_structure(data)
    analyse_structure(data + samples.random_bytes(500))


def test_locators_ignore_data_that_is_not_theirs():
    assert locate_jpeg(b"not a jpeg") is None
    assert locate_png(b"not a png") is None
    assert locate_pe(b"not an exe") is None
    assert locate_zip(b"no zip here") is None


def test_random_bytes_are_mapped_quickly(tmp_path):
    path = tmp_path / "big.bin"
    path.write_bytes(samples.jpeg() + samples.random_bytes(50 * 1024 * 1024))
    started = time.perf_counter()
    result = analyse_file(path)
    assert time.perf_counter() - started < 15
    assert kinds(result)[-1] == ("appended", [])


# --- In the pipeline -------------------------------------------------------------------


def test_upload_shows_the_hidden_zip(client, verified_user):
    data = samples.jpeg() + samples.zip_archive()
    response = client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(data), "photo.jpg", "image/jpeg")},
        content_type="multipart/form-data",
    )
    public_id = response.get_json()["id"]
    body = client.get(f"/api/analyses/{public_id}/static").get_json()
    assert body["identify"]["result"]["content_format"] == "jpeg"  # fooled, like normal checkers
    assert [r["owners"] for r in body["static"]["result"]["regions"]] == [["jpeg"], ["zip"]]

    page = client.get(f"/analyses/{public_id}").get_data(as_text=True)
    assert "File map" in page and "2 complete, separate structures" in page


def test_leftover_data_says_which_complete_file_it_holds(tmp_path):
    photo = samples.jpeg()
    path = tmp_path / "photo.jpg"
    path.write_bytes(photo + samples.pe())
    result = analyse_file(path)
    assert kinds(result) == [("structure", ["jpeg"]), ("appended", [])]  # no program owns it
    assert result["regions"][1]["contains"] == [
        {"format": "pe", "start": len(photo), "end": len(photo) + len(samples.pe())}
    ]
    message = next(f["message"] for f in result["findings"] if f["code"] == "appended_data")
    assert "it contains a complete Windows executable (PE)" in message
