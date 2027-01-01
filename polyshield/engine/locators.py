"""Structure locators: follow each format's internal structure to find where it
starts and where it really ends.

A signature only says "this looks like the start of a JPEG". A locator walks
the JPEG's markers one by one until the end-of-image marker, so we know the
picture occupies, say, bytes 0-28,754 and anything after that is something else.

Every locator treats the file as hostile:
- every length and offset is checked against the file size before use,
- every loop has a hard limit on how many steps it may take,
- a broken structure is reported as incomplete, never as an exception.
"""

import struct
import zlib
from dataclasses import dataclass, field

MAX_STEPS = 200_000  # markers, chunks or blocks per structure
MAX_ZIP_ENTRIES = 2_000
MAX_ZIP_NAMES_REPORTED = 50
ZIP_EOCD_SEARCH = 22 + 65_535  # the end record plus the longest possible comment


@dataclass
class Span:
    format: str
    start: int
    end: int  # exclusive: the structure occupies bytes start .. end-1
    complete: bool  # False when the structure is broken or cut short
    details: dict = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    @property
    def size(self) -> int:
        return self.end - self.start


def _u16be(data, offset) -> int:
    return struct.unpack_from(">H", data, offset)[0]


def _u32be(data, offset) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def _u16le(data, offset) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32le(data, offset) -> int:
    return struct.unpack_from("<I", data, offset)[0]


# --------------------------------------------------------------------------
# JPEG: markers FF xx, from SOI (FF D8) to EOI (FF D9)
# --------------------------------------------------------------------------


def locate_jpeg(data, start: int = 0) -> Span | None:
    size = len(data)
    if data[start : start + 3] != b"\xff\xd8\xff":
        return None
    pos, steps, markers = start + 2, 0, 0
    while pos < size and steps < MAX_STEPS:
        steps += 1
        if data[pos] != 0xFF:
            return Span("jpeg", start, pos, False, {"markers": markers}, ["expected a marker"])
        while pos < size and data[pos] == 0xFF:  # fill bytes
            pos += 1
        if pos >= size:
            break
        marker = data[pos]
        pos += 1
        markers += 1
        if marker == 0xD9:  # end of image
            return Span("jpeg", start, pos, True, {"markers": markers})
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # markers without a length
            continue
        if pos + 2 > size:
            break
        length = _u16be(data, pos)
        if length < 2:
            return Span("jpeg", start, pos, False, {"markers": markers}, ["bad segment length"])
        pos += length
        if marker == 0xDA:  # start of scan: compressed image data follows
            # Skip to the next real marker. Inside image data, FF is followed by 00
            # (a "stuffed" byte) or by a restart marker D0-D7. pos only moves
            # forward, so this always finishes.
            while pos + 1 < size:
                if (
                    data[pos] == 0xFF
                    and data[pos + 1] != 0x00
                    and not 0xD0 <= data[pos + 1] <= 0xD7
                ):
                    break
                nxt = data.find(b"\xff", pos + 1)
                pos = nxt if nxt != -1 else size
    return Span("jpeg", start, min(pos, size), False, {"markers": markers}, ["no end-of-image"])


# --------------------------------------------------------------------------
# PNG: 8-byte signature, then chunks (length, type, data, CRC) up to IEND
# --------------------------------------------------------------------------


def locate_png(data, start: int = 0) -> Span | None:
    size = len(data)
    if data[start : start + 8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos, chunks, crc_errors, types = start + 8, 0, 0, []
    while pos + 12 <= size and chunks < MAX_STEPS:
        length = _u32be(data, pos)
        kind = bytes(data[pos + 4 : pos + 8])
        end = pos + 12 + length
        if length > 0x7FFFFFFF or end > size:
            return Span("png", start, size, False, {"chunks": chunks}, ["chunk runs past the end"])
        crc = _u32be(data, end - 4)
        if zlib.crc32(data[pos + 4 : end - 4]) & 0xFFFFFFFF != crc:
            crc_errors += 1
        chunks += 1
        if len(types) < 20:
            types.append(kind.decode("latin-1"))
        pos = end
        if kind == b"IEND":
            details = {"chunks": chunks, "chunk_types": types, "crc_errors": crc_errors}
            problems = [f"{crc_errors} chunk checksum error(s)"] if crc_errors else []
            return Span("png", start, pos, True, details, problems)
    return Span("png", start, min(pos, size), False, {"chunks": chunks}, ["no IEND chunk"])


# --------------------------------------------------------------------------
# GIF: header, screen descriptor, then image/extension blocks up to 0x3B
# --------------------------------------------------------------------------


def _skip_sub_blocks(data, pos: int, size: int) -> int | None:
    steps = 0
    while pos < size and steps < MAX_STEPS:
        block = data[pos]
        pos += 1 + block
        steps += 1
        if block == 0:
            return pos
    return None


def locate_gif(data, start: int = 0) -> Span | None:
    size = len(data)
    if data[start : start + 6] not in (b"GIF87a", b"GIF89a"):
        return None
    if start + 13 > size:
        return Span("gif", start, size, False, {}, ["header cut short"])
    flags = data[start + 10]
    pos = start + 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    images = 0
    for _ in range(MAX_STEPS):
        if pos >= size:
            break
        block = data[pos]
        if block == 0x3B:  # trailer
            return Span("gif", start, pos + 1, True, {"images": images})
        if block == 0x21:  # extension: label, then sub-blocks
            pos = _skip_sub_blocks(data, pos + 2, size)
        elif block == 0x2C:  # image descriptor
            if pos + 10 > size:
                break
            local = data[pos + 9]
            pos += 10 + (3 * 2 ** ((local & 7) + 1) if local & 0x80 else 0)
            pos = _skip_sub_blocks(data, pos + 1, size)  # +1: LZW minimum code size
            images += 1
        else:
            return Span("gif", start, pos, False, {"images": images}, ["unknown block"])
        if pos is None:
            break
    return Span("gif", start, size, False, {"images": images}, ["no trailer"])


# --------------------------------------------------------------------------
# PDF: from the %PDF- header to the last %%EOF
# --------------------------------------------------------------------------


def locate_pdf(data, start: int) -> Span | None:
    size = len(data)
    if data[start : start + 5] != b"%PDF-":
        return None
    version = bytes(data[start + 5 : start + 8]).decode("latin-1", "replace")
    last_eof = data.rfind(b"%%EOF", start)
    if last_eof == -1:
        return Span("pdf", start, size, False, {"version": version}, ["no %%EOF marker"])
    end = last_eof + 5
    while end < size and data[end] in b"\r\n \t\x00" and end - last_eof < 12:
        end += 1  # line ending after %%EOF belongs to the PDF
    revisions, cursor = 0, start
    while revisions < 1000 and (cursor := data.find(b"%%EOF", cursor, end)) != -1:
        revisions += 1  # each incremental update of a PDF adds another %%EOF
        cursor += 5
    details = {"version": version, "revisions": revisions}
    return Span("pdf", start, end, True, details)


# --------------------------------------------------------------------------
# ZIP: found from the END record, then followed back to where it starts
# --------------------------------------------------------------------------


def locate_zip(data) -> Span | None:
    size = len(data)
    search_from = max(0, size - ZIP_EOCD_SEARCH)
    eocd = data.rfind(b"PK\x05\x06", search_from)
    while eocd != -1:
        if eocd + 22 <= size and eocd + 22 + _u16le(data, eocd + 20) <= size:
            break  # a well-formed end record (comment fits inside the file)
        eocd = data.rfind(b"PK\x05\x06", search_from, eocd)
    if eocd == -1:
        return None

    entries = _u16le(data, eocd + 10)
    cd_size = _u32le(data, eocd + 12)
    cd_offset = _u32le(data, eocd + 16)
    comment = _u16le(data, eocd + 20)
    end = eocd + 22 + comment
    # Offsets inside a ZIP are counted from where the ZIP itself begins. If
    # other data was put in front of it, everything is shifted by that amount.
    shift = eocd - cd_size - cd_offset
    if shift < 0 or cd_offset == 0xFFFFFFFF:
        return Span(
            "zip", 0, end, False, {"entries": entries}, ["central directory is inconsistent"]
        )

    pos, names, local_offsets, problems = shift + cd_offset, [], [], []
    for _ in range(min(entries, MAX_ZIP_ENTRIES)):
        if pos + 46 > size or data[pos : pos + 4] != b"PK\x01\x02":
            problems.append("central directory entry is damaged")
            break
        name_len, extra_len, comment_len = (_u16le(data, pos + o) for o in (28, 30, 32))
        local_offsets.append(_u32le(data, pos + 42))
        if len(names) < MAX_ZIP_NAMES_REPORTED:
            names.append(bytes(data[pos + 46 : pos + 46 + name_len]).decode("utf-8", "replace"))
        pos += 46 + name_len + extra_len + comment_len

    begin = shift + min(local_offsets) if local_offsets else shift
    if local_offsets and data[begin : begin + 4] != b"PK\x03\x04":
        problems.append("first file entry is not where the directory says")
    details = {
        "entries": entries,
        "names": names,
        "names_truncated": entries > len(names),
        "prefix_bytes": begin,  # data in front of the ZIP
        "comment_bytes": comment,
    }
    return Span("zip", begin, end, not problems, details, problems)


# --------------------------------------------------------------------------
# PE (Windows executable): headers, then sections, then any signature
# --------------------------------------------------------------------------


def locate_pe(data, start: int = 0) -> Span | None:
    size = len(data)
    if data[start : start + 2] != b"MZ" or start + 64 > size:
        return None
    e_lfanew = _u32le(data, start + 0x3C)
    header = start + e_lfanew
    if e_lfanew < 64 or header + 24 > size or data[header : header + 4] != b"PE\x00\x00":
        return Span("pe", start, min(size, start + 64), False, {}, ["no PE header (DOS stub only)"])

    sections = _u16le(data, header + 6)
    optional_size = _u16le(data, header + 20)
    optional = header + 24
    table = optional + optional_size
    if sections > 96 or table + 40 * sections > size:
        return Span("pe", start, size, False, {"sections": sections}, ["section table is broken"])

    magic = _u16le(data, optional) if optional + 2 <= size else 0
    kind = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, "unknown")
    end = table + 40 * sections
    names = []
    for index in range(sections):
        entry = table + 40 * index
        names.append(bytes(data[entry : entry + 8]).rstrip(b"\x00").decode("latin-1"))
        raw_size, raw_pointer = _u32le(data, entry + 16), _u32le(data, entry + 20)
        if raw_size:
            end = max(end, start + raw_pointer + raw_size)

    # An Authenticode signature is stored after the sections and belongs to the file.
    directory = optional + (96 if kind == "PE32" else 112) + 4 * 8  # entry 4: security
    signed = False
    if kind != "unknown" and directory + 8 <= min(size, optional + optional_size):
        cert_offset, cert_size = _u32le(data, directory), _u32le(data, directory + 4)
        if cert_offset and cert_size and cert_offset + cert_size <= size:
            end = max(end, start + cert_offset + cert_size)
            signed = True

    problems = ["sections run past the end of the file"] if end > size else []
    details = {"kind": kind, "sections": names, "signed": signed}
    return Span("pe", start, min(end, size), not problems, details, problems)


LOCATORS = {
    "jpeg": locate_jpeg,
    "png": locate_png,
    "gif": locate_gif,
    "pdf": locate_pdf,
    "pe": locate_pe,
}
