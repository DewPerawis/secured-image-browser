import base64
import io
import struct
import sys
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import crypto_core as cc  # noqa: E402

PASSWORD = "correct horse battery staple"

# Written by the original implementation (byte-by-byte XOR) before the refactor.
LEGACY_PASSWORD = "legacy-password"
LEGACY_BLOB = base64.b64decode(
    "SVRDUzMyMS1Hcm91cDE0yb+O7COrQOGy1zUf8/eekzVVPL28Vjgb9eFxvlWAfsQAAAAC"
    "AAAAAwOCxIkNtB8DlN3B4ZmmTfjmUinu4r7AKugkDgNsveKw74cpdbSx7WhNAcj3TrVy"
    "l5N+AQ=="
)
LEGACY_PIXELS = np.arange(18, dtype=np.uint8).reshape(2, 3, 3) * 7


def random_image(height, width, seed=0):
    rng = np.random.default_rng(seed)
    return rng.integers(0, 256, (height, width, 3), dtype=np.uint8)


class RoundTripTests(unittest.TestCase):
    def test_round_trip_small_and_large_images(self):
        for shape in [(1, 1), (1, 7), (13, 5), (768, 1024)]:
            with self.subTest(shape=shape):
                image = random_image(*shape)
                blob, noise = cc.encrypt_image_blob(image, PASSWORD)
                self.assertEqual(noise.shape, image.shape)
                self.assertEqual(len(blob), cc.MIN_BLOB_LEN + image.size)
                self.assertTrue(
                    np.array_equal(cc.decrypt_image_blob(blob, PASSWORD), image)
                )

    def test_unicode_password(self):
        image = random_image(4, 4)
        blob, _ = cc.encrypt_image_blob(image, "รหัสผ่าน-🔒")
        self.assertTrue(
            np.array_equal(cc.decrypt_image_blob(blob, "รหัสผ่าน-🔒"), image)
        )

    def test_same_input_encrypts_differently_each_time(self):
        image = random_image(8, 8)
        first, _ = cc.encrypt_image_blob(image, PASSWORD)
        second, _ = cc.encrypt_image_blob(image, PASSWORD)
        salt = slice(len(cc.MAGIC), len(cc.MAGIC) + cc.SALT_LEN)
        nonce = slice(salt.stop, salt.stop + cc.NONCE_LEN)
        self.assertNotEqual(first[salt], second[salt])
        self.assertNotEqual(first[nonce], second[nonce])
        self.assertNotEqual(first[cc.HEADER_LEN :], second[cc.HEADER_LEN :])


class CompatibilityTests(unittest.TestCase):
    def test_file_from_original_implementation_still_opens(self):
        pixels = cc.decrypt_image_blob(LEGACY_BLOB, LEGACY_PASSWORD)
        self.assertTrue(np.array_equal(pixels, LEGACY_PIXELS))

    def test_aes_ctr_equals_xor_with_keystream(self):
        key, nonce = bytes(range(32)), bytes(range(16))
        for length in (0, 1, 15, 16, 17, 100_003):
            with self.subTest(length=length):
                data = np.random.default_rng(length).bytes(length)
                keystream = cc.aes_ctr(key, nonce, b"\x00" * length)
                expected = bytes(a ^ b for a, b in zip(data, keystream))
                self.assertEqual(cc.aes_ctr(key, nonce, data), expected)


class RejectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = random_image(4, 5)
        cls.blob, _ = cc.encrypt_image_blob(cls.image, PASSWORD)

    def test_wrong_password(self):
        with self.assertRaisesRegex(ValueError, "Integrity check failed"):
            cc.decrypt_image_blob(self.blob, "wrong password")

    def test_single_bit_flip_in_every_field(self):
        magic_end = len(cc.MAGIC)
        salt_end = magic_end + cc.SALT_LEN
        nonce_end = salt_end + cc.NONCE_LEN
        offsets = {
            "magic": 0,
            "salt": magic_end,
            "nonce": salt_end,
            "height": nonce_end + 3,
            "width": nonce_end + 7,
            "channels": nonce_end + 8,
            "first ciphertext byte": cc.HEADER_LEN,
            "last ciphertext byte": len(self.blob) - cc.TAG_LEN - 1,
            "first tag byte": len(self.blob) - cc.TAG_LEN,
            "last tag byte": len(self.blob) - 1,
        }
        for field, offset in offsets.items():
            with self.subTest(field=field):
                modified = bytearray(self.blob)
                modified[offset] ^= 1
                with self.assertRaises(ValueError):
                    cc.decrypt_image_blob(bytes(modified), PASSWORD)

    def test_swapped_dimensions_fail_the_integrity_check(self):
        # 5x4 has the same byte count as 4x5, so only the HMAC can catch this.
        modified = bytearray(self.blob)
        start = cc.HEADER_LEN - cc.SHAPE_LEN
        modified[start : cc.HEADER_LEN] = struct.pack(cc.SHAPE_PACK, 5, 4, 3)
        with self.assertRaisesRegex(ValueError, "Integrity check failed"):
            cc.decrypt_image_blob(bytes(modified), PASSWORD)

    def test_short_truncated_or_extended_files(self):
        cases = {
            "empty": b"",
            "20 bytes": self.blob[:20],
            "magic only": cc.MAGIC,
            "magic and junk": cc.MAGIC + b"short",
            "one byte below minimum": self.blob[: cc.MIN_BLOB_LEN - 1],
            "last byte missing": self.blob[:-1],
            "trailing byte": self.blob + b"\x00",
        }
        for name, blob in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    cc.decrypt_image_blob(blob, PASSWORD)

    def test_invalid_magic(self):
        with self.assertRaisesRegex(ValueError, "magic"):
            cc.decrypt_image_blob(b"X" * 200, PASSWORD)

    def test_invalid_dimensions(self):
        prefix = self.blob[: cc.HEADER_LEN - cc.SHAPE_LEN]
        for shape in [(0, 5, 3), (4, 0, 3), (4, 5, 1), (4, 5, -3)]:
            with self.subTest(shape=shape):
                blob = prefix + struct.pack(cc.SHAPE_PACK, *shape) + b"\x00" * 92
                with self.assertRaisesRegex(ValueError, "dimensions"):
                    cc.decrypt_image_blob(blob, PASSWORD)

    def test_empty_password(self):
        with self.assertRaisesRegex(ValueError, "Password"):
            cc.encrypt_image_blob(self.image, "")
        with self.assertRaisesRegex(ValueError, "Password"):
            cc.decrypt_image_blob(self.blob, "")

    def test_encrypt_rejects_unsupported_arrays(self):
        cases = {
            "float": np.zeros((2, 2, 3), dtype=np.float32),
            "grayscale": np.zeros((2, 2), dtype=np.uint8),
            "rgba": np.zeros((2, 2, 4), dtype=np.uint8),
            "empty": np.zeros((0, 2, 3), dtype=np.uint8),
            "not an array": [[1, 2, 3]],
        }
        for name, value in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    cc.encrypt_image_blob(value, PASSWORD)


class ImageHelperTests(unittest.TestCase):
    def test_image_to_array_converts_to_rgb(self):
        for mode in ("RGB", "RGBA", "L", "P"):
            with self.subTest(mode=mode):
                array = cc.image_to_array(Image.new(mode, (6, 4)))
                self.assertEqual(array.shape, (4, 6, 3))
                self.assertEqual(array.dtype, np.uint8)

    def test_png_and_bmp_round_trip(self):
        image = random_image(9, 11)
        for fmt, encode in (("PNG", cc.to_png_bytes), ("BMP", cc.to_bmp_bytes)):
            with self.subTest(format=fmt):
                reopened = Image.open(io.BytesIO(encode(cc.array_to_image(image))))
                self.assertEqual(reopened.format, fmt)
                self.assertTrue(np.array_equal(cc.image_to_array(reopened), image))


if __name__ == "__main__":
    unittest.main()
