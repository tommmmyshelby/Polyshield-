import io
import zipfile

import pytest

from polyshield.engine.identify import identify
from polyshield.engine.polyglot import IS_POLYGLOT, LABELS, decide
from polyshield.engine.structure import analyse_file
from polyshield.engine.validation import validate_file
from polyshield.pipeline.stages import PIPELINE
from tests import samples


def evidence(tmp_path, data, ext, mime=None):
    """Run identify + static + validate the way the pipeline does."""
    path = tmp_path / f"sample{ext}"
    path.write_bytes(data)
    previous = {"identify": identify(str(path), ext, mime), "static": analyse_file(path)}
    previous["validate"] = validate_file(path, previous)
    return previous


def label_of(tmp_path, data, ext, mime=None):
    return decide(evidence(tmp_path, data, ext, mime))


def pdf_with_png_inside():
    return samples.pdf().replace(b"%%EOF", b"") + b"\n" + samples.png() + b"\n%%EOF\n"


# --- Real files, one per label ------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "build", "ext", "label", "formats"),
    [
        ("normal photo", samples.jpeg, ".jpg", "not_detected", ["jpeg"]),
        ("normal PDF", samples.pdf, ".pdf", "not_detected", ["pdf"]),
        ("normal executable", samples.pe, ".exe", "not_detected", ["pe"]),
        ("DOCX is a ZIP by design", samples.docx, ".docx", "not_detected", ["ooxml"]),
        ("JPEG + ZIP", lambda: samples.jpeg() + samples.zip_archive(), ".jpg", "confirmed",
         ["jpeg", "zip"]),
        ("GIF + ZIP", lambda: samples.gif() + samples.zip_archive(), ".gif", "confirmed",
         ["gif", "zip"]),
        ("PDF + ZIP", lambda: samples.pdf() + samples.zip_archive(), ".pdf", "confirmed",
         ["pdf", "zip"]),
        ("PE + ZIP (self-extracting)", lambda: samples.pe() + samples.zip_archive(),
         ".exe", "confirmed", ["pe", "zip"]),
        ("JPEG + PDF, PDF header too far in", lambda: samples.jpeg(size=(600, 400)) + samples.pdf(),
         ".jpg", "likely", ["jpeg", "pdf"]),
        ("JPEG + damaged ZIP", lambda: samples.jpeg() + samples.zip_archive()[:-10], ".jpg",
         "possible", ["jpeg"]),
        ("PNG stored inside a PDF", pdf_with_png_inside, ".pdf", "embedded", ["pdf"]),
        ("plain text", lambda: b"just some notes\n" * 100, ".txt", "uncertain", []),
    ],
)  # fmt: skip
def test_real_files_get_the_right_label(tmp_path, name, build, ext, label, formats):
    result = label_of(tmp_path, build(), ext)
    assert result["label"] == label, (name, result["reasons"])
    assert result["formats"] == formats
    assert result["is_polyglot"] is IS_POLYGLOT[label]
    assert result["reasons"]


def test_likely_says_which_format_needed_repairs(tmp_path):
    result = label_of(tmp_path, samples.jpeg(size=(600, 400)) + samples.pdf(), ".jpg")
    clean = {i["format"]: i["clean"] for i in result["interpretations"]}
    assert clean == {"jpeg": True, "pdf": False}
    assert "PDF document: the parser had to repair" in result["reasons"][1]


def test_zip_based_format_is_named_specifically(tmp_path):
    result = label_of(tmp_path, samples.jpeg() + samples.docx(), ".jpg")
    assert result["label"] == "confirmed"
    assert result["formats"] == ["jpeg", "ooxml"]
    assert result["interpretations"][1]["base"] == "zip"


def test_renamed_executable_is_a_mismatch_not_a_polyglot(tmp_path):
    result = label_of(tmp_path, samples.pe(), ".jpg", "image/jpeg")
    assert result["label"] == "not_detected"
    assert result["claim"] == {
        "claimed": ["jpeg"],
        "type_mismatch": True,
        "claim_is_an_interpretation": False,
    }


def test_honest_claim_that_hides_a_second_format(tmp_path):
    result = label_of(tmp_path, samples.jpeg() + samples.zip_archive(), ".jpg", "image/jpeg")
    codes = [f["code"] for f in result["findings"]]
    assert codes == ["polyglot_confirmed", "claim_hides_second_format"]
    assert result["claim"]["claim_is_an_interpretation"] is True
    assert result["claim"]["type_mismatch"] is False  # the claim is true, just incomplete


def test_unrecognised_extra_data_is_noted_but_not_a_polyglot(tmp_path):
    result = label_of(tmp_path, samples.jpeg() + b"some appended notes\n" * 60, ".jpg")
    assert result["label"] == "not_detected"
    assert "extra data" in result["reasons"][1]


# --- Programs hidden inside other files ---------------------------------------------


def codes_and_severity(result):
    return [(f["code"], f["severity"]) for f in result["findings"]]


@pytest.mark.parametrize(
    ("outer", "ext"), [(samples.jpeg, ".jpg"), (samples.png, ".png"), (samples.pdf, ".pdf")]
)
def test_program_hidden_in_a_photo_or_pdf_is_embedded_and_flagged(tmp_path, outer, ext):
    # Windows only runs an EXE that starts at byte 0, so this is not a polyglot,
    # but a program riding inside a photo is a classic smuggling trick.
    data = outer() + samples.pe()
    result = label_of(tmp_path, data, ext)
    assert result["label"] == "embedded"
    assert result["is_polyglot"] is False
    start = len(outer())
    assert result["evidence"]["embedded_valid"] == [
        {"format": "pe", "start": start, "end": len(data)}
    ]
    assert ("hidden_executable", "high") in codes_and_severity(result)


def test_program_inside_an_archive_is_normal(tmp_path):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:  # stored, not compressed
        z.writestr("setup.exe", samples.pe())
    result = label_of(tmp_path, archive.getvalue(), ".zip")
    assert result["label"] == "embedded"
    assert ("hidden_executable", "info") in codes_and_severity(result)


def test_program_bundled_in_an_installer_is_common(tmp_path):
    result = label_of(tmp_path, samples.pe() + samples.pe(), ".exe")
    assert result["label"] == "not_detected"
    assert "hidden_executable" not in [code for code, _ in codes_and_severity(result)]
    assert "bundled by an installer" in result["reasons"][-1]
    assert not any("extra data" in reason for reason in result["reasons"])


# --- Rules that need hand-made evidence ------------------------------------------------


def base_evidence(accepted=("jpeg",), clean=None, **validate):
    clean = list(accepted if clean is None else clean)
    return {
        "identify": {"declared": {"formats_by_extension": ["jpeg"], "formats_by_mime": []}},
        "static": {"structures": [], "findings": []},
        "validate": {
            "checked": {fmt: ["structure found in the file map"] for fmt in accepted},
            "whole_file": {
                fmt: {"accepted": True, "parser": "x", "details": {}} for fmt in accepted
            },
            "accepted": list(accepted),
            "accepted_clean": clean,
            "carved": [],
            "embedded": [],
            **validate,
        },
    }


def test_missing_evidence_is_uncertain():
    previous = base_evidence()
    del previous["validate"]
    result = decide(previous)
    assert result["label"] == "uncertain"
    assert "validate" in result["reasons"][0]


def test_valid_file_cut_out_of_the_hidden_part_is_possible():
    carved = [{"format": "pe", "start": 100, "end": 900, "accepted": True}]
    result = decide(base_evidence(carved=carved))
    assert result["label"] == "possible"
    assert "bytes 100–899" in result["reasons"][0]
    assert result["evidence"]["hidden_valid"] == [{"format": "pe", "start": 100, "end": 900}]


def test_same_format_inside_is_normal():
    # A photo with a preview thumbnail: a JPEG inside a JPEG.
    embedded = [{"format": "jpeg", "start": 200, "end": 1200, "accepted": True}]
    result = decide(base_evidence(embedded=embedded))
    assert result["label"] == "not_detected"
    assert "thumbnail" in result["reasons"][-1]


def test_a_claim_alone_is_not_evidence_of_a_second_format():
    previous = base_evidence()
    previous["validate"]["checked"]["pdf"] = ["claimed by the upload"]
    assert decide(previous)["label"] == "not_detected"


def test_nothing_accepted_lists_what_was_tried():
    previous = base_evidence(accepted=())
    previous["validate"]["whole_file"] = {"jpeg": {"accepted": False, "errors": ["broken"]}}
    result = decide(previous)
    assert result["label"] == "uncertain"
    assert "tried: JPEG image" in result["reasons"][0]


def test_every_label_has_a_finding_and_an_answer():
    assert set(IS_POLYGLOT) == set(LABELS)
    assert len(LABELS) == 6


def test_stage_runs_last_and_outside_the_child():
    names = [stage.name for stage in PIPELINE]
    assert names[-1] == "polyglot"
    assert PIPELINE[-1].isolated is False  # it never opens the file


# --- In the pipeline -------------------------------------------------------------------


def upload(client, data, name="photo.jpg", mime="image/jpeg"):
    response = client.post(
        "/api/analyses",
        data={"file": (io.BytesIO(data), name, mime)},
        content_type="multipart/form-data",
    )
    return response.get_json()["id"]


def test_upload_gets_a_polyglot_label(client, verified_user):
    public_id = upload(client, samples.jpeg() + samples.zip_archive())
    body = client.get(f"/api/analyses/{public_id}/polyglot").get_json()
    assert body["status"] == "completed"
    assert body["polyglot"]["result"]["label"] == "confirmed"
    assert body["validate"]["result"]["accepted"] == ["jpeg", "zip"]

    page = client.get(f"/analyses/{public_id}").get_data(as_text=True)
    assert "Polyglot check" in page and "Polyglot confirmed" in page


def test_upload_warns_about_a_hidden_program(client, verified_user):
    public_id = upload(client, samples.jpeg() + samples.pe())
    result = client.get(f"/api/analyses/{public_id}/polyglot").get_json()["polyglot"]["result"]
    assert result["label"] == "embedded"
    page = client.get(f"/analyses/{public_id}").get_data(as_text=True)
    assert "Hidden executable:" in page and "smuggle a program" in page


def test_other_users_cannot_see_the_polyglot_result(client, verified_user, make_user, login):
    public_id = upload(client, samples.jpeg())
    client.post("/auth/logout")
    make_user(email="other@example.com", username="other", is_verified=True)
    login(email="other@example.com")
    assert client.get(f"/api/analyses/{public_id}/polyglot").status_code == 404
