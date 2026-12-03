# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "cryptography",
# ]
# ///

"""Restore the data directory from its encrypted, published representation."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

from archive_format import (
    ArchiveError,
    BASE64_LINE_LENGTH,
    CHUNK_BINARY_SIZE,
    MANIFEST_FORMAT,
    MANIFEST_VERSION,
    decrypt_file,
    read_password,
)


MAX_MANIFEST_SIZE = 16 * 1024 * 1024
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
MANIFEST_KEYS = {
    "base64_line_length",
    "binary_chunk_size",
    "chunks",
    "encoding",
    "encrypted_sha256",
    "encrypted_size",
    "format",
    "manifest_hmac",
    "version",
}
CHUNK_KEYS = {
    "decoded_size",
    "encoded_sha256",
    "encoded_size",
    "file",
    "index",
}
WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and SHA256_PATTERN.fullmatch(value) is not None


def _load_manifest(base_directory: Path) -> dict[str, object]:
    path = base_directory / "manifest.json"
    try:
        if path.stat().st_size > MAX_MANIFEST_SIZE:
            raise ArchiveError("manifest is unreasonably large")
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ArchiveError("manifest.json is missing") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchiveError("manifest.json is invalid") from exc

    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS:
        raise ArchiveError("manifest has an unsupported structure")
    if (
        manifest["format"] != MANIFEST_FORMAT
        or not _is_int(manifest["version"])
        or manifest["version"] != MANIFEST_VERSION
    ):
        raise ArchiveError("manifest format or version is unsupported")
    if manifest["encoding"] != "base64":
        raise ArchiveError("manifest encoding is unsupported")
    if (
        not _is_int(manifest["base64_line_length"])
        or manifest["base64_line_length"] != BASE64_LINE_LENGTH
    ):
        raise ArchiveError("manifest Base64 line length is unsupported")
    if (
        not _is_int(manifest["binary_chunk_size"])
        or manifest["binary_chunk_size"] != CHUNK_BINARY_SIZE
    ):
        raise ArchiveError("manifest chunk size is unsupported")
    if not _is_int(manifest["encrypted_size"]) or manifest["encrypted_size"] <= 0:
        raise ArchiveError("manifest encrypted size is invalid")
    if not _is_sha256(manifest["encrypted_sha256"]):
        raise ArchiveError("manifest encrypted hash is invalid")
    if not _is_sha256(manifest["manifest_hmac"]):
        raise ArchiveError("manifest authentication value is invalid")

    chunks = manifest["chunks"]
    if not isinstance(chunks, list) or not chunks:
        raise ArchiveError("manifest contains no chunks")

    decoded_total = 0
    for offset, chunk in enumerate(chunks, start=1):
        if not isinstance(chunk, dict) or set(chunk) != CHUNK_KEYS:
            raise ArchiveError("manifest chunk entry is invalid")
        expected_file = f"chunks/chunk-{offset:06d}.b64"
        if (
            not _is_int(chunk["index"])
            or chunk["index"] != offset
            or chunk["file"] != expected_file
        ):
            raise ArchiveError("manifest chunk ordering is invalid")
        decoded_size = chunk["decoded_size"]
        encoded_size = chunk["encoded_size"]
        if not _is_int(decoded_size) or not 0 < decoded_size <= CHUNK_BINARY_SIZE:
            raise ArchiveError("manifest decoded chunk size is invalid")
        if offset < len(chunks) and decoded_size != CHUNK_BINARY_SIZE:
            raise ArchiveError("a non-final chunk has an invalid size")
        encoded_characters = 4 * ((decoded_size + 2) // 3)
        encoded_lines = (encoded_characters + BASE64_LINE_LENGTH - 1) // BASE64_LINE_LENGTH
        expected_encoded_size = encoded_characters + encoded_lines
        if not _is_int(encoded_size) or encoded_size != expected_encoded_size:
            raise ArchiveError("manifest encoded chunk size is invalid")
        if not _is_sha256(chunk["encoded_sha256"]):
            raise ArchiveError("manifest chunk hash is invalid")
        decoded_total += decoded_size

    if decoded_total != manifest["encrypted_size"]:
        raise ArchiveError("manifest encrypted size does not match its chunks")
    return manifest


def _decode_base64_lines(encoded: bytes) -> bytes:
    if not encoded.endswith(b"\n"):
        raise ArchiveError("a chunk has invalid Base64 line endings")
    lines = encoded[:-1].split(b"\n")
    if not lines or not 0 < len(lines[-1]) <= BASE64_LINE_LENGTH:
        raise ArchiveError("a chunk has an invalid final Base64 line")
    if any(len(line) != BASE64_LINE_LENGTH for line in lines[:-1]):
        raise ArchiveError("a chunk has an invalid Base64 line length")
    try:
        return base64.b64decode(b"".join(lines), validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ArchiveError("a chunk contains invalid Base64 data") from exc


def _canonicalize_base64_line_endings(encoded: bytes) -> bytes:
    """Accept consistent LF or CRLF and return the canonical LF representation."""
    if b"\r" not in encoded:
        return encoded
    content_without_crlf = encoded.replace(b"\r\n", b"")
    if b"\r" in content_without_crlf or b"\n" in content_without_crlf:
        raise ArchiveError("a chunk has mixed or invalid Base64 line endings")
    return encoded.replace(b"\r\n", b"\n")


def _assemble_container(
    base_directory: Path, manifest: dict[str, object], destination: Path
) -> None:
    complete_hash = hashlib.sha256()
    with destination.open("xb") as output_file:
        for chunk in manifest["chunks"]:
            chunk_path = base_directory / str(chunk["file"])
            if chunk_path.is_symlink() or not chunk_path.is_file():
                raise ArchiveError("a required chunk is missing or is not a regular file")
            encoded = _canonicalize_base64_line_endings(chunk_path.read_bytes())
            if len(encoded) != chunk["encoded_size"]:
                raise ArchiveError("a chunk has an unexpected canonical encoded size")
            if hashlib.sha256(encoded).hexdigest() != chunk["encoded_sha256"]:
                raise ArchiveError("a chunk failed its encoded hash check")
            decoded = _decode_base64_lines(encoded)
            if len(decoded) != chunk["decoded_size"]:
                raise ArchiveError("a chunk has an unexpected decoded size")
            complete_hash.update(decoded)
            output_file.write(decoded)

    if complete_hash.hexdigest() != manifest["encrypted_sha256"]:
        raise ArchiveError("the assembled encrypted container failed its hash check")


def _safe_member_path(name: str) -> tuple[str, ...]:
    if not name or "\0" in name or "\\" in name or name.startswith("/"):
        raise ArchiveError("ZIP archive contains an unsafe member name")
    pure_path = PurePosixPath(name)
    parts = pure_path.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ArchiveError("ZIP archive contains path traversal")
    for part in parts:
        if ":" in part or part.endswith((" ", ".")):
            raise ArchiveError("ZIP archive contains a non-portable member name")
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise ArchiveError("ZIP archive contains a reserved member name")
    return parts


def _member_kind(info: zipfile.ZipInfo) -> str:
    if info.flag_bits & 0x1:
        raise ArchiveError("ZIP archive unexpectedly uses built-in encryption")
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(unix_mode)
    if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
        raise ArchiveError("ZIP archive contains a link or special file")
    if info.is_dir():
        if file_type not in {0, stat.S_IFDIR}:
            raise ArchiveError("ZIP member type is inconsistent")
        return "directory"
    if file_type == stat.S_IFDIR:
        raise ArchiveError("ZIP member type is inconsistent")
    return "file"


def _validated_members(
    archive: zipfile.ZipFile,
) -> list[tuple[zipfile.ZipInfo, tuple[str, ...], str]]:
    members: list[tuple[zipfile.ZipInfo, tuple[str, ...], str]] = []
    known: dict[tuple[str, ...], str] = {}

    for info in archive.infolist():
        parts = _safe_member_path(info.filename)
        kind = _member_kind(info)
        identity = tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)
        if identity in known:
            raise ArchiveError("ZIP archive contains duplicate member paths")
        known[identity] = kind
        members.append((info, parts, kind))

    for _, parts, _ in members:
        identity = tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)
        for end in range(1, len(identity)):
            if known.get(identity[:end]) == "file":
                raise ArchiveError("ZIP archive places a member below a file")
    return members


def _extract_zip(archive_path: Path, destination: Path) -> tuple[int, int]:
    file_count = 0
    directory_count = 0
    try:
        with zipfile.ZipFile(archive_path, "r") as archive:
            members = _validated_members(archive)
            for info, parts, kind in sorted(
                members, key=lambda item: (len(item[1]), item[1])
            ):
                target = destination.joinpath(*parts)
                if kind == "directory":
                    target.mkdir(parents=True, exist_ok=True)
                    directory_count += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info, "r") as source_file, target.open("xb") as output_file:
                    shutil.copyfileobj(source_file, output_file)
                unix_mode = (info.external_attr >> 16) & 0o777
                if unix_mode:
                    os.chmod(target, unix_mode)
                file_count += 1
    except zipfile.BadZipFile as exc:
        raise ArchiveError("decrypted ZIP archive is invalid") from exc
    return file_count, directory_count


def _remove_temporary_destination(path: Path, parent: Path, prefix: str) -> None:
    resolved = path.resolve(strict=False)
    if resolved.parent != parent or not resolved.name.startswith(prefix):
        raise ArchiveError("refusing to remove an unexpected temporary path")
    if resolved.exists():
        shutil.rmtree(resolved)


def extract_publication(
    base_directory: Path, destination: Path, password_file: Path
) -> dict[str, int]:
    """Validate, decrypt, and transactionally restore a publication."""
    base_directory = base_directory.resolve(strict=True)
    destination = destination.expanduser().resolve(strict=False)
    password_file = password_file.expanduser().resolve(strict=False)
    if destination == base_directory or base_directory in destination.parents:
        raise ArchiveError("destination must be outside the publication repository")
    if destination.exists() or destination.is_symlink():
        raise ArchiveError(f"destination already exists: {destination}")
    if not destination.name:
        raise ArchiveError("destination must name a new directory")

    manifest = _load_manifest(base_directory)
    password = read_password(password_file)
    with tempfile.TemporaryDirectory(prefix="archive-extract-") as work_name:
        work = Path(work_name)
        container = work / "data.enc"
        archive = work / "data.zip"
        _assemble_container(base_directory, manifest, container)
        decrypt_file(container, archive, password, manifest)

        destination.parent.mkdir(parents=True, exist_ok=True)
        prefix = f".{destination.name}.extract-"
        temporary = Path(tempfile.mkdtemp(prefix=prefix, dir=destination.parent))
        try:
            file_count, directory_count = _extract_zip(archive, temporary)
            os.replace(temporary, destination)
        except Exception:
            _remove_temporary_destination(temporary, destination.parent, prefix)
            raise

    return {"directories": directory_count, "files": file_count}


def _parser(script_directory: Path) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Restore data from authenticated encrypted chunks."
    )
    parser.add_argument("destination", type=Path, help="new directory to create")
    parser.add_argument(
        "--password-file",
        type=Path,
        default=Path("password.txt"),
        help="single-line UTF-8 password file (default: ./password.txt)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    script_directory = Path(__file__).resolve().parent
    args = _parser(script_directory).parse_args(argv)
    try:
        result = extract_publication(
            script_directory,
            args.destination,
            args.password_file,
        )
    except (ArchiveError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Restored {result['files']} file(s) and "
        f"{result['directories']} directories to {args.destination}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
