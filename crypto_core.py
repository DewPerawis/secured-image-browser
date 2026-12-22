"""Authenticated image encryption for the Secured Image Browser.

Password -> Scrypt -> HKDF-SHA256 -> AES-256-CTR + HMAC-SHA256 (Encrypt-then-MAC).

Layout of an encrypted ``.itcs312`` file:

    MAGIC | salt (16) | nonce (16) | shape (9) | ciphertext (H*W*C) | tag (32)

The tag authenticates every byte that comes before it.
"""

import io
import os
import struct

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PIL import Image

# MAGIC and HKDF_INFO say "ITCS321" although the course code is ITCS312. The typo
# is part of the file format: changing either value would make every existing
# .itcs312 file impossible to open.
MAGIC = b"ITCS321-Group14"
HKDF_INFO = b"ITCS321-Group14-AES-CTR-HMAC-Project"

SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32
SHAPE_PACK = "!IIb"  # height, width, channels
SHAPE_LEN = struct.calcsize(SHAPE_PACK)
CHANNELS = 3
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN + SHAPE_LEN
MIN_BLOB_LEN = HEADER_LEN + TAG_LEN


# ---------- Key derivation ----------
def derive_master_key(password: str, salt: bytes, length: int = 64) -> bytes:
    """Stretch a password into a master key with Scrypt."""
    kdf = Scrypt(salt=salt, length=length, n=2**15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def split_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive independent 32-byte encryption and MAC keys with HKDF-SHA256."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=HKDF_INFO)
    derived = hkdf.derive(master_key)
    return derived[:32], derived[32:]


# ---------- AES-CTR and HMAC ----------
def aes_ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Apply AES-CTR. The same operation encrypts and decrypts."""
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return cipher.update(data) + cipher.finalize()


def hmac_tag(key: bytes, *blocks: bytes) -> bytes:
    """Compute one HMAC-SHA256 tag over several blocks."""
    h = hmac.HMAC(key, hashes.SHA256())
    for block in blocks:
        h.update(block)
    return h.finalize()


def hmac_verify(key: bytes, expected: bytes, *blocks: bytes) -> None:
    """Verify a tag in constant time. Raises InvalidSignature on mismatch."""
    h = hmac.HMAC(key, hashes.SHA256())
    for block in blocks:
        h.update(block)
    h.verify(expected)


# ---------- Image helpers ----------
def image_to_array(img: Image.Image) -> np.ndarray:
    """Convert any Pillow image to an RGB uint8 array (H, W, 3)."""
    return np.array(img.convert("RGB"), dtype=np.uint8)


def array_to_image(arr: np.ndarray) -> Image.Image:
    """Convert an (H, W, 3) array to a Pillow image."""
    return Image.fromarray(arr.astype(np.uint8))


def _save_as(img: Image.Image, fmt: str) -> bytes:
    buffer = io.BytesIO()
    img.convert("RGB").save(buffer, format=fmt)
    return buffer.getvalue()


def to_png_bytes(img: Image.Image) -> bytes:
    return _save_as(img, "PNG")


def to_bmp_bytes(img: Image.Image) -> bytes:
    return _save_as(img, "BMP")


# ---------- Encrypt / decrypt ----------
def _require_password(password: str) -> None:
    if not password:
        raise ValueError("Password must not be empty")


def encrypt_image_blob(arr: np.ndarray, password: str) -> tuple[bytes, np.ndarray]:
    """Encrypt an RGB uint8 image.

    Returns the ``.itcs312`` file contents and the ciphertext reshaped as an
    image, which the UI shows as a noise preview.
    """
    _require_password(password)
    if not isinstance(arr, np.ndarray) or arr.dtype != np.uint8:
        raise ValueError("Image must be a uint8 NumPy array")
    if arr.ndim != 3 or arr.shape[2] != CHANNELS:
        raise ValueError("Image must have shape (height, width, 3)")
    height, width, channels = arr.shape
    if height == 0 or width == 0:
        raise ValueError("Image must not be empty")

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    enc_key, mac_key = split_keys(derive_master_key(password, salt))

    ciphertext = aes_ctr(enc_key, nonce, arr.tobytes())
    header = MAGIC + salt + nonce + struct.pack(SHAPE_PACK, height, width, channels)
    blob = header + ciphertext + hmac_tag(mac_key, header, ciphertext)

    noise = np.frombuffer(ciphertext, dtype=np.uint8).reshape(arr.shape)
    return blob, noise


def decrypt_image_blob(blob: bytes, password: str) -> np.ndarray:
    """Decrypt ``.itcs312`` file contents back to an (H, W, 3) uint8 array.

    Raises ValueError if the password is empty or wrong, or if the file is
    malformed, truncated or modified. Pixels are only decrypted once the HMAC
    has been verified.
    """
    _require_password(password)
    if not blob.startswith(MAGIC):
        raise ValueError("Not a valid .itcs312 file (invalid magic header)")
    if len(blob) < MIN_BLOB_LEN:
        raise ValueError("File is too short or truncated")

    header = blob[:HEADER_LEN]
    ciphertext = blob[HEADER_LEN:-TAG_LEN]
    tag = blob[-TAG_LEN:]

    pos = len(MAGIC)
    salt = header[pos : pos + SALT_LEN]
    pos += SALT_LEN
    nonce = header[pos : pos + NONCE_LEN]
    pos += NONCE_LEN
    height, width, channels = struct.unpack(SHAPE_PACK, header[pos:])

    if height == 0 or width == 0 or channels != CHANNELS:
        raise ValueError("Invalid image dimensions in file header")
    if len(ciphertext) != height * width * channels:
        raise ValueError("File size does not match the image dimensions")

    enc_key, mac_key = split_keys(derive_master_key(password, salt))
    try:
        hmac_verify(mac_key, tag, header, ciphertext)
    except InvalidSignature:
        raise ValueError(
            "Integrity check failed: wrong password or modified file"
        ) from None

    pixels = aes_ctr(enc_key, nonce, ciphertext)
    return np.frombuffer(pixels, dtype=np.uint8).reshape(height, width, channels)
