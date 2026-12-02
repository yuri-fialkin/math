"""Shared version-1 encrypted-container primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


CONTAINER_MAGIC = b"CRYPTZIP"
CONTAINER_VERSION = 1
MANIFEST_FORMAT = "encrypted-data-chunks"
MANIFEST_VERSION = 2

AES_KEY_LENGTH = 32
MANIFEST_KEY_LENGTH = 32
KEY_MATERIAL_LENGTH = AES_KEY_LENGTH + MANIFEST_KEY_LENGTH
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
KDF_N = 2**16
KDF_R = 8
KDF_P = 1

CHUNK_BINARY_SIZE = 6 * 1024 * 1024
BASE64_LINE_LENGTH = 76
IO_BLOCK_SIZE = 1024 * 1024
MAX_HEADER_SIZE = 64 * 1024


class ArchiveError(Exception):
    """A safe, user-facing archive validation or processing failure."""


def read_password(path: Path) -> bytes:
    """Read the first UTF-8 line as a non-empty password."""
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except FileNotFoundError as exc:
        raise ArchiveError(f"password file does not exist: {path}") from exc
    except UnicodeDecodeError as exc:
        raise ArchiveError("password file must contain UTF-8 text") from exc

    line_ends = [position for marker in ("\r", "\n") if (position := text.find(marker)) >= 0]
    first_line = text[: min(line_ends)] if line_ends else text
    if not first_line:
        raise ArchiveError("password must not be empty")
    return first_line.encode("utf-8")


def _derive_keys(password: bytes, salt: bytes) -> tuple[bytes, bytes]:
    material = Scrypt(
        salt=salt,
        length=KEY_MATERIAL_LENGTH,
        n=KDF_N,
        r=KDF_R,
        p=KDF_P,
    ).derive(password)
    return material[:AES_KEY_LENGTH], material[AES_KEY_LENGTH:]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _decode_b64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise ArchiveError(f"container header field {field!r} is invalid")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ArchiveError(f"container header field {field!r} is invalid") from exc


def _header_object(salt: bytes, nonce: bytes) -> dict[str, object]:
    return {
        "archive": {"format": "zip"},
        "cipher": {
            "name": "AES-256-GCM",
            "nonce": _b64(nonce),
            "tag_length": TAG_LENGTH,
        },
        "kdf": {
            "length": KEY_MATERIAL_LENGTH,
            "n": KDF_N,
            "name": "scrypt",
            "p": KDF_P,
            "r": KDF_R,
            "salt": _b64(salt),
        },
        "version": CONTAINER_VERSION,
    }


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _read_exact(stream: BinaryIO, size: int, description: str) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ArchiveError(f"encrypted container has a truncated {description}")
    return data


def _parse_header(header_bytes: bytes) -> tuple[bytes, bytes]:
    try:
        header = json.loads(header_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchiveError("encrypted container header is invalid") from exc
    if not isinstance(header, dict):
        raise ArchiveError("encrypted container header is invalid")

    try:
        kdf = header["kdf"]
        cipher = header["cipher"]
        if not isinstance(kdf, dict) or not isinstance(cipher, dict):
            raise KeyError
        salt = _decode_b64(kdf["salt"], "kdf.salt")
        nonce = _decode_b64(cipher["nonce"], "cipher.nonce")
    except KeyError as exc:
        raise ArchiveError("encrypted container header is incomplete") from exc

    if len(salt) != SALT_LENGTH or len(nonce) != NONCE_LENGTH:
        raise ArchiveError("encrypted container salt or nonce has an invalid length")
    if header != _header_object(salt, nonce):
        raise ArchiveError("encrypted container uses an unsupported format")
    return salt, nonce


def calculate_manifest_hmac(manifest: dict[str, object], key: bytes) -> str:
    """Authenticate the canonical manifest, excluding its HMAC field."""
    unsigned = {name: value for name, value in manifest.items() if name != "manifest_hmac"}
    return hmac.new(key, _canonical_json(unsigned), hashlib.sha256).hexdigest()


def encrypt_file(source: Path, destination: Path, password: bytes) -> bytes:
    """Stream-encrypt a file into the version-1 authenticated container."""
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    header_bytes = _canonical_json(_header_object(salt, nonce))
    prefix = CONTAINER_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    encryption_key, manifest_key = _derive_keys(password, salt)

    encryptor = Cipher(algorithms.AES(encryption_key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(prefix)

    with source.open("rb") as source_file, destination.open("xb") as output_file:
        output_file.write(prefix)
        while block := source_file.read(IO_BLOCK_SIZE):
            output_file.write(encryptor.update(block))
        output_file.write(encryptor.finalize())
        output_file.write(encryptor.tag)
    return manifest_key


def decrypt_file(
    source: Path,
    destination: Path,
    password: bytes,
    manifest: dict[str, object],
) -> None:
    """Authenticate and stream-decrypt a version-1 container."""
    total_size = source.stat().st_size
    minimum_size = len(CONTAINER_MAGIC) + 4 + 2 + TAG_LENGTH
    if total_size < minimum_size:
        raise ArchiveError("encrypted container is too short")

    with source.open("rb") as input_file:
        magic = _read_exact(input_file, len(CONTAINER_MAGIC), "magic")
        if magic != CONTAINER_MAGIC:
            raise ArchiveError("encrypted container has an unknown format")

        length_bytes = _read_exact(input_file, 4, "header length")
        header_size = struct.unpack(">I", length_bytes)[0]
        if not 2 <= header_size <= MAX_HEADER_SIZE:
            raise ArchiveError("encrypted container header size is invalid")
        header_bytes = _read_exact(input_file, header_size, "header")
        prefix = magic + length_bytes + header_bytes
        salt, nonce = _parse_header(header_bytes)

        ciphertext_size = total_size - len(prefix) - TAG_LENGTH
        if ciphertext_size < 0:
            raise ArchiveError("encrypted container is truncated")
        input_file.seek(total_size - TAG_LENGTH)
        tag = _read_exact(input_file, TAG_LENGTH, "authentication tag")
        input_file.seek(len(prefix))

        encryption_key, manifest_key = _derive_keys(password, salt)
        supplied_hmac = manifest.get("manifest_hmac")
        expected_hmac = calculate_manifest_hmac(manifest, manifest_key)
        if not isinstance(supplied_hmac, str) or not hmac.compare_digest(
            supplied_hmac, expected_hmac
        ):
            raise ArchiveError(
                "authentication failed: the password is wrong or the data was modified"
            )

        decryptor = Cipher(
            algorithms.AES(encryption_key), modes.GCM(nonce, tag)
        ).decryptor()
        decryptor.authenticate_additional_data(prefix)

        remaining = ciphertext_size
        try:
            with destination.open("xb") as output_file:
                while remaining:
                    block = input_file.read(min(IO_BLOCK_SIZE, remaining))
                    if not block:
                        raise ArchiveError("encrypted container is truncated")
                    remaining -= len(block)
                    output_file.write(decryptor.update(block))
                output_file.write(decryptor.finalize())
        except InvalidTag as exc:
            destination.unlink(missing_ok=True)
            raise ArchiveError(
                "authentication failed: the password is wrong or the data was modified"
            ) from exc
        except Exception:
            destination.unlink(missing_ok=True)
            raise
