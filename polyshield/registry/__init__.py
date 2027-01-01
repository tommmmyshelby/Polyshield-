"""Loading and checking the format registry (formats.yaml).

The registry is checked strictly when it loads: a typo (an unknown field, a
bad hex string, a reference to a format that does not exist) stops Polyshield
from starting, instead of silently producing wrong analysis results.

This module is pure Python (no Flask, no database), so the isolated analysis
child process can use it.
"""

import hashlib
from dataclasses import dataclass
from functools import cache
from importlib import resources

import yaml

FAMILIES = {"document", "image", "archive", "executable"}
ROLES = {"header", "trailer", "structure"}
LOCATORS = {"pdf", "jpeg", "png", "gif", "zip", "pe"}
PARSERS = {"pikepdf", "pillow", "zipfile", "pefile"}
MIN_SCAN_ELSEWHERE_BYTES = 4

FORMAT_FIELDS = {
    "id", "name", "family", "extensions", "mimes", "magika_labels", "built_on", "zip_markers",
    "signatures", "locator", "parser", "sandbox_profile",
}  # fmt: skip
SIGNATURE_FIELDS = {"hex", "ascii", "role", "where", "scan_elsewhere"}


class RegistryError(ValueError):
    """formats.yaml contains a mistake."""


@dataclass(frozen=True)
class Signature:
    format_id: str
    pattern: bytes
    role: str
    where: str  # "start", "within" or "anywhere"
    within: int | None  # byte limit when where == "within"
    scan_elsewhere: bool

    def valid_at(self, offset: int) -> bool:
        """Would a real parser accept this pattern at this offset?"""
        if self.where == "start":
            return offset == 0
        if self.where == "within":
            return offset < self.within
        return True

    @property
    def label(self) -> str:
        return f"{self.format_id}:{self.role}:{self.pattern.hex(' ')}"


@dataclass(frozen=True)
class FormatSpec:
    id: str
    name: str
    family: str
    extensions: tuple[str, ...]
    mimes: tuple[str, ...]
    signatures: tuple[Signature, ...]
    magika_labels: tuple[str, ...] = ()
    built_on: str | None = None
    zip_markers: tuple[str, ...] = ()
    locator: str | None = None
    parser: str | None = None
    sandbox_profile: str | None = None


@dataclass(frozen=True)
class Registry:
    version: int
    formats: dict[str, FormatSpec]
    digest: str  # short hash of formats.yaml, recorded with every result

    def get(self, format_id: str) -> FormatSpec:
        return self.formats[format_id]

    def all_signatures(self) -> list[Signature]:
        return [sig for spec in self.formats.values() for sig in spec.signatures]

    def by_extension(self, extension: str | None) -> list[FormatSpec]:
        ext = (extension or "").lower()
        return [spec for spec in self.formats.values() if ext and ext in spec.extensions]

    def by_mime(self, mime: str | None) -> list[FormatSpec]:
        value = (mime or "").lower()
        return [spec for spec in self.formats.values() if value and value in spec.mimes]

    def by_magika_label(self, label: str | None) -> FormatSpec | None:
        for spec in self.formats.values():
            if label and label in spec.magika_labels:
                return spec
        return None

    def base_of(self, format_id: str) -> str:
        """The format at the bottom of the built_on chain (docx -> zip)."""
        spec = self.formats[format_id]
        return self.base_of(spec.built_on) if spec.built_on else spec.id

    def related(self, a: str, b: str) -> bool:
        """True when one format is built on the other (so the pair is NOT a polyglot)."""
        return a == b or self.base_of(a) == self.base_of(b)


# --------------------------------------------------------------------------
# Loading and validation
# --------------------------------------------------------------------------


def _pattern(raw: dict, where: str) -> bytes:
    if ("hex" in raw) == ("ascii" in raw):
        raise RegistryError(f"{where}: give exactly one of 'hex' or 'ascii'")
    if "ascii" in raw:
        text = raw["ascii"]
        if not isinstance(text, str) or not text or not text.isascii():
            raise RegistryError(f"{where}: 'ascii' must be non-empty ASCII text")
        return text.encode("ascii")
    try:
        pattern = bytes.fromhex(str(raw["hex"]))
    except ValueError:
        raise RegistryError(f"{where}: invalid hex {raw['hex']!r}") from None
    if not pattern:
        raise RegistryError(f"{where}: empty hex pattern")
    return pattern


def _signature(format_id: str, raw: dict, index: int) -> Signature:
    where = f"format '{format_id}', signature {index + 1}"
    if not isinstance(raw, dict):
        raise RegistryError(f"{where}: must be a mapping")
    unknown = set(raw) - SIGNATURE_FIELDS
    if unknown:
        raise RegistryError(f"{where}: unknown field(s) {sorted(unknown)}")

    pattern = _pattern(raw, where)
    role = raw.get("role")
    if role not in ROLES:
        raise RegistryError(f"{where}: role must be one of {sorted(ROLES)}")

    position = raw.get("where")
    within = None
    if isinstance(position, dict) and set(position) == {"within"}:
        within = position["within"]
        if not isinstance(within, int) or within <= 0:
            raise RegistryError(f"{where}: 'within' must be a positive number of bytes")
        position = "within"
    elif position not in ("start", "anywhere"):
        raise RegistryError(f"{where}: where must be start, anywhere or {{within: N}}")

    scan_elsewhere = raw.get("scan_elsewhere", position == "anywhere")
    if not isinstance(scan_elsewhere, bool):
        raise RegistryError(f"{where}: scan_elsewhere must be true or false")
    if len(pattern) < MIN_SCAN_ELSEWHERE_BYTES and (scan_elsewhere or position == "anywhere"):
        raise RegistryError(
            f"{where}: patterns shorter than {MIN_SCAN_ELSEWHERE_BYTES} bytes occur by chance; "
            "they may only be checked at a fixed position"
        )
    return Signature(format_id, pattern, role, position, within, scan_elsewhere)


def _format(raw: dict) -> FormatSpec:
    if not isinstance(raw, dict) or "id" not in raw:
        raise RegistryError("every format needs an 'id'")
    fid = raw["id"]
    where = f"format '{fid}'"
    unknown = set(raw) - FORMAT_FIELDS
    if unknown:
        raise RegistryError(f"{where}: unknown field(s) {sorted(unknown)}")
    if not isinstance(fid, str) or not fid.isidentifier() or fid != fid.lower():
        raise RegistryError(f"{where}: id must be a lower-case identifier")
    if raw.get("family") not in FAMILIES:
        raise RegistryError(f"{where}: family must be one of {sorted(FAMILIES)}")
    if not raw.get("name"):
        raise RegistryError(f"{where}: missing name")

    extensions = tuple(raw.get("extensions") or ())
    for ext in extensions:
        if not (isinstance(ext, str) and ext.startswith(".") and ext == ext.lower()):
            raise RegistryError(f"{where}: extension {ext!r} must be lower case and start with '.'")
    mimes = tuple(str(m).lower() for m in raw.get("mimes") or ())
    magika_labels = tuple(raw.get("magika_labels") or ())
    if any(not isinstance(label, str) or label != label.lower() for label in magika_labels):
        raise RegistryError(f"{where}: magika_labels must be lower-case names")

    signatures = tuple(_signature(fid, s, i) for i, s in enumerate(raw.get("signatures") or ()))
    built_on = raw.get("built_on")
    if not signatures and not built_on:
        raise RegistryError(f"{where}: needs signatures, or built_on another format")
    if raw.get("zip_markers") and built_on != "zip":
        raise RegistryError(f"{where}: zip_markers only make sense with built_on: zip")

    locator = raw.get("locator")
    if locator is not None and locator not in LOCATORS:
        raise RegistryError(f"{where}: unknown locator {locator!r}")
    parser = raw.get("parser")
    if parser is not None and parser not in PARSERS:
        raise RegistryError(f"{where}: unknown parser {parser!r}")

    return FormatSpec(
        id=fid,
        name=raw["name"],
        family=raw["family"],
        extensions=extensions,
        mimes=mimes,
        signatures=signatures,
        magika_labels=magika_labels,
        built_on=built_on,
        zip_markers=tuple(raw.get("zip_markers") or ()),
        locator=locator,
        parser=parser,
        sandbox_profile=raw.get("sandbox_profile"),
    )


def parse_registry(text: str) -> Registry:
    try:
        data = yaml.safe_load(text)  # safe_load: YAML cannot run code
    except yaml.YAMLError as exc:
        raise RegistryError(f"formats.yaml is not valid YAML: {exc}") from None
    if not isinstance(data, dict) or data.get("version") != 1:
        raise RegistryError("formats.yaml must start with 'version: 1'")

    formats: dict[str, FormatSpec] = {}
    for raw in data.get("formats") or ():
        spec = _format(raw)
        if spec.id in formats:
            raise RegistryError(f"format '{spec.id}' is defined twice")
        formats[spec.id] = spec

    label_owner: dict[str, str] = {}
    for spec in formats.values():
        for label in spec.magika_labels:
            if label in label_owner:
                raise RegistryError(
                    f"formats '{label_owner[label]}' and '{spec.id}' "
                    f"share the Magika label {label!r}"
                )
            label_owner[label] = spec.id

    for spec in formats.values():
        if spec.built_on is not None and spec.built_on not in formats:
            raise RegistryError(f"format '{spec.id}': built_on '{spec.built_on}' does not exist")
    _check_no_cycles(formats)

    seen: dict[tuple[bytes, str], str] = {}
    for spec in formats.values():
        for sig in spec.signatures:
            key = (sig.pattern, sig.role)
            if key in seen:
                raise RegistryError(
                    f"formats '{seen[key]}' and '{spec.id}' share the signature {sig.label}"
                )
            seen[key] = spec.id

    digest = hashlib.sha256(text.encode()).hexdigest()[:12]
    return Registry(version=1, formats=formats, digest=digest)


def _check_no_cycles(formats: dict[str, FormatSpec]) -> None:
    for spec in formats.values():
        seen, current = set(), spec
        while current.built_on:
            if current.id in seen:
                raise RegistryError(f"format '{spec.id}': built_on forms a loop")
            seen.add(current.id)
            current = formats[current.built_on]


@cache
def load_registry() -> Registry:
    """The registry shipped with Polyshield (read once, then cached)."""
    text = resources.files("polyshield.registry").joinpath("formats.yaml").read_text("utf-8")
    return parse_registry(text)
