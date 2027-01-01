"""Small, valid test files built in memory.

Every test sample is generated here, so the test suite needs no downloaded
files and never touches real malware.
"""

import io
import random
import struct
import zipfile

from PIL import Image


def jpeg(colour=(200, 30, 30), size=(64, 48)) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", size, colour).save(buffer, "JPEG")
    return buffer.getvalue()


def png(colour=(30, 200, 30), size=(64, 48)) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", size, colour).save(buffer, "PNG")
    return buffer.getvalue()


def gif(size=(64, 48)) -> bytes:
    buffer = io.BytesIO()
    Image.new("P", size).save(buffer, "GIF")
    return buffer.getvalue()


def pdf() -> bytes:
    """A minimal one-page PDF with a correct cross-reference table."""
    objects = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Resources<<>>>>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj" % number + body + b"endobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)


def zip_archive(members: dict[str, str] | None = None) -> bytes:
    members = members or {"readme.txt": "hello polyshield " * 20}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def docx() -> bytes:
    """A ZIP laid out like a Word document (what makes it a DOCX, not a polyglot)."""
    return zip_archive(
        {
            "[Content_Types].xml": (
                '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                'package/2006/content-types"><Override PartName="/word/document.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.'
                'wordprocessingml.document.main+xml"/></Types>'
            ),
            "_rels/.rels": "<Relationships/>",
            "word/document.xml": "<w:document><w:body><w:p>Hi</w:p></w:body></w:document>",
        }
    )


def pe() -> bytes:
    """A minimal, well-formed 32-bit Windows executable with one code section.

    It is never run; it only needs correct headers so detectors and parsers
    recognise it. Its code is a single "ret" instruction.
    """
    file_alignment, section_alignment = 0x200, 0x1000
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)  # e_lfanew: PE header right after the DOS header

    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)  # PE32
    struct.pack_into("<I", optional, 4, file_alignment)  # SizeOfCode
    struct.pack_into("<I", optional, 16, section_alignment)  # AddressOfEntryPoint
    struct.pack_into("<I", optional, 20, section_alignment)  # BaseOfCode
    struct.pack_into("<I", optional, 28, 0x400000)  # ImageBase
    struct.pack_into("<I", optional, 32, section_alignment)
    struct.pack_into("<I", optional, 36, file_alignment)
    struct.pack_into("<H", optional, 40, 4)  # OS version
    struct.pack_into("<H", optional, 48, 4)  # subsystem version
    struct.pack_into("<I", optional, 56, 2 * section_alignment)  # SizeOfImage
    struct.pack_into("<I", optional, 60, file_alignment)  # SizeOfHeaders
    struct.pack_into("<H", optional, 68, 3)  # subsystem: console
    struct.pack_into("<I", optional, 72, 0x100000)  # stack reserve
    struct.pack_into("<I", optional, 76, 0x1000)  # stack commit
    struct.pack_into("<I", optional, 80, 0x100000)  # heap reserve
    struct.pack_into("<I", optional, 84, 0x1000)  # heap commit
    struct.pack_into("<I", optional, 92, 16)  # number of data directories

    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0x0102)
    section = struct.pack(
        "<8sIIIIIIHHI", b".text", 0x1000, section_alignment, file_alignment, file_alignment,
        0, 0, 0, 0, 0x60000020,
    )  # fmt: skip

    headers = bytes(dos) + b"PE\x00\x00" + file_header + bytes(optional) + section
    headers = headers.ljust(file_alignment, b"\x00")
    code = b"\xc3".ljust(file_alignment, b"\x00")  # ret
    return headers + code


def random_bytes(size: int, seed: int = 1234) -> bytes:
    """Random-looking bytes that are the same on every run (a fixed seed).

    Tests must give the same result every time; truly random data
    (os.urandom) can make a borderline check pass on one run and fail on the next.
    """
    return random.Random(seed).randbytes(size)  # noqa: S311 - test data, not security
