import io

import pytest

from polyshield.engine.identify import assess, declared_formats, identify
from polyshield.registry import load_registry
from tests import samples

REGISTRY = load_registry()


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def codes(result):
    return [f["code"] for f in result["findings"]]


# --- Real detectors on real (generated) files -------------------------------------


@pytest.mark.parametrize(
    ("name", "builder", "ext", "mime", "expected"),
    [
        ("photo.jpg", samples.jpeg, ".jpg", "image/jpeg", "jpeg"),
        ("pic.png", samples.png, ".png", "image/png", "png"),
        ("anim.gif", samples.gif, ".gif", "image/gif", "gif"),
        ("doc.pdf", samples.pdf, ".pdf", "application/pdf", "pdf"),
        ("files.zip", samples.zip_archive, ".zip", "application/zip", "zip"),
        ("tool.exe", samples.pe, ".exe", None, "pe"),
    ],
)
def test_honest_files_are_consistent(tmp_path, name, builder, ext, mime, expected):
    result = identify(write(tmp_path, name, builder()), ext, mime)
    assert result["libmagic"]["format"] == expected
    assert result["magika"]["format"] == expected
    assert result["header"]["format"] == expected
    assert result["content_format"] == expected
    assert result["agreement"] == "consistent"
    assert result["findings"] == []


def test_docx_is_consistent_even_though_its_header_says_zip(tmp_path):
    result = identify(write(tmp_path, "report.docx", samples.docx()), ".docx", None)
    assert result["header"]["format"] == "zip"  # a DOCX really is a ZIP inside
    assert result["content_format"] == "ooxml"  # the more specific answer wins
    assert result["agreement"] == "consistent"


def test_renamed_executable_is_a_type_mismatch(tmp_path):
    result = identify(write(tmp_path, "holiday.jpg", samples.pe()), ".jpg", "image/jpeg")
    assert result["content_format"] == "pe"
    assert result["agreement"] == "mismatch"
    finding = result["findings"][0]
    assert finding["code"] == "type_mismatch" and finding["severity"] == "high"
    assert "JPEG image" in finding["message"] and "Windows executable" in finding["message"]


def test_pdf_disguised_as_jpeg(tmp_path):
    result = identify(write(tmp_path, "x.jpg", samples.pdf()), ".jpg", "image/jpeg")
    assert "type_mismatch" in codes(result)


def test_unsupported_content_is_reported_not_guessed(tmp_path):
    result = identify(write(tmp_path, "notes.txt", b"plain text\n" * 30), ".txt", "text/plain")
    assert result["content_format"] is None
    assert "unrecognised_content" in codes(result)


def test_identify_alone_cannot_see_an_appended_zip(tmp_path):
    # Detecting the hidden ZIP is the job of the later stages (map + parsers).
    data = samples.jpeg() + samples.zip_archive()
    result = identify(write(tmp_path, "photo.jpg", data), ".jpg", "image/jpeg")
    assert result["content_format"] == "jpeg"


# --- The comparison logic on its own -------------------------------------------------


def opinions(libmagic=None, magika=None, magika_score=1.0, header=None):
    return (
        {"format": libmagic, "available": True},
        {"format": magika, "score": magika_score, "available": True},
        {"format": header},
    )


def test_detectors_that_disagree_are_reported():
    declared = declared_formats(".jpg", None, REGISTRY)
    result = assess(declared, *opinions("jpeg", "png", header="jpeg"), REGISTRY)
    assert result["agreement"] == "detectors_disagree"
    assert result["content_format"] is None
    assert "detectors_disagree" in codes(result)


def test_unsure_magika_is_not_counted():
    declared = declared_formats(".png", None, REGISTRY)
    result = assess(declared, *opinions("png", "jpeg", magika_score=0.2, header="png"), REGISTRY)
    assert result["content_format"] == "png"
    assert result["votes"] == {"libmagic": "png", "header": "png"}
    assert "magika_low_confidence" in codes(result)


def test_extension_and_mime_that_contradict_each_other():
    declared = declared_formats(".png", "application/pdf", REGISTRY)
    result = assess(declared, *opinions("png", "png", header="png"), REGISTRY)
    assert "claim_inconsistent" in codes(result)


def test_no_claim_at_all():
    declared = declared_formats(None, None, REGISTRY)
    result = assess(declared, *opinions("zip", "zip", header="zip"), REGISTRY)
    assert result["agreement"] == "undetermined"
    assert "no_claim" in codes(result)


# --- In the pipeline -----------------------------------------------------------------


def test_upload_runs_the_identify_stage(client, verified_user):
    response = client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(samples.pe()), "holiday.jpg", "image/jpeg")},
        content_type="multipart/form-data",
    )
    detail = client.get(response.get_json()["url"]).get_json()
    stages = {s["stage"]: s for s in detail["stages"]}
    assert stages["identify"]["status"] == "completed"
    assert stages["identify"]["result"]["agreement"] == "mismatch"

    page = client.get(f"/analyses/{detail['id']}").get_data(as_text=True)
    assert "Identity" in page and "type_mismatch" not in page  # shown as words, not codes
    assert "claims to be JPEG image" in page
