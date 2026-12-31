"""Quarantine storage for uploaded samples.

Rules:
- A file is stored under a name derived from its SHA-256 hash, never the
  uploader's filename, so path tricks like "../../etc/passwd" are impossible.
- Files are written to a temporary file first, hashed while streaming (the
  whole file is never held in memory), then moved into place in one atomic
  step, so a half-written file can never appear under a real hash.
- Stored files are read-only, inside directories only this user can open, and
  the quarantine lives outside the web folder and outside the git repository.
- Identical content is stored once.
"""

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

CHUNK_SIZE = 1024 * 1024  # read uploads 1 MB at a time
DIR_MODE = 0o700  # only the Polyshield user can enter the folders
FILE_MODE = 0o400  # stored samples are read-only


class IntakeError(Exception):
    """A problem with the uploaded file that the user should be told about."""


class EmptyFileError(IntakeError):
    pass


class FileTooLargeError(IntakeError):
    pass


@dataclass(frozen=True)
class StoredFile:
    sha256: str
    size: int
    rel_path: str  # path inside the quarantine, e.g. "ab/cd/abcd…"
    newly_stored: bool  # False when identical content was already stored


class QuarantineStore:
    def __init__(self, root: Path, max_bytes: int):
        self.root = Path(root)
        self.max_bytes = max_bytes
        self.incoming = self.root / ".incoming"

    # -- writing ---------------------------------------------------------------

    def save_stream(self, stream: BinaryIO) -> StoredFile:
        self._make_dir(self.root)
        self._make_dir(self.incoming)

        digest = hashlib.sha256()
        size = 0
        fd, tmp_name = tempfile.mkstemp(dir=self.incoming, prefix="upload-")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as tmp:
                while chunk := stream.read(CHUNK_SIZE):
                    size += len(chunk)
                    if size > self.max_bytes:
                        # Second line of defence; Flask's MAX_CONTENT_LENGTH is the first.
                        raise FileTooLargeError(
                            f"The file is larger than {self.max_bytes // (1024 * 1024)} MB."
                        )
                    digest.update(chunk)
                    tmp.write(chunk)
                tmp.flush()
                os.fsync(tmp.fileno())  # make sure the bytes are on disk before moving

            if size == 0:
                raise EmptyFileError("The file is empty.")

            sha256 = digest.hexdigest()
            rel_path = self.rel_path_for(sha256)
            final_path = self.root / rel_path

            if final_path.exists():
                tmp_path.unlink()  # identical content already stored
                return StoredFile(sha256, size, rel_path, newly_stored=False)

            self._make_dir(final_path.parent.parent)
            self._make_dir(final_path.parent)
            os.chmod(tmp_path, FILE_MODE)
            os.replace(tmp_path, final_path)  # atomic move on the same filesystem
            return StoredFile(sha256, size, rel_path, newly_stored=True)
        except BaseException:
            tmp_path.unlink(missing_ok=True)  # never leave partial uploads behind
            raise

    # -- reading ---------------------------------------------------------------

    @staticmethod
    def rel_path_for(sha256: str) -> str:
        """Two folder levels from the hash keep any one folder small."""
        return f"{sha256[:2]}/{sha256[2:4]}/{sha256}"

    def path_for(self, rel_path: str) -> Path:
        """Absolute path of a stored sample, refusing anything outside the quarantine."""
        path = (self.root / rel_path).resolve()
        if not path.is_relative_to(self.root.resolve()):
            raise ValueError("Path is outside the quarantine.")
        return path

    # -- helpers ---------------------------------------------------------------

    @staticmethod
    def _make_dir(path: Path) -> None:
        path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
