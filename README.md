# Secured Image Browser

A Streamlit web app that encrypts images with a password, stores them as authenticated `.itcs312` files, and decrypts them only if the password is right and the file has not been modified.

## Features

- **Encrypt** any image Pillow can open (PNG, JPG, BMP, ...) and download it as an `.itcs312` file, with a preview of the ciphertext as random noise.
- **Decrypt** an `.itcs312` file and download the image as PNG or BMP.
- **View and convert** normal images to PNG or BMP.
- **Detect** wrong passwords, truncated files, and any modification before a single pixel is decrypted.

## How it works

```mermaid
flowchart LR
    P[Password] --> S["Scrypt<br/>N=2^15, r=8, p=1"]
    R1["Random salt<br/>16 bytes"] --> S
    S -->|64-byte master key| H[HKDF-SHA256]
    H -->|32-byte key| E[AES-256-CTR]
    H -->|32-byte key| M[HMAC-SHA256]
    I[RGB pixels] --> E
    R2["Random nonce<br/>16 bytes"] --> E
    E -->|ciphertext| M
    M --> F[".itcs312 file"]
    E --> F
```

The scheme is **Encrypt-then-MAC**. Encryption and authentication use separate keys, and every file gets a new salt and nonce, so encrypting the same image twice with the same password gives two different files.

### `.itcs312` file format

| Field | Size (bytes) | Content |
|---|---:|---|
| Magic | 15 | `ITCS321-Group14` |
| Salt | 16 | Random Scrypt salt |
| Nonce | 16 | Random AES-CTR initial counter |
| Shape | 9 | Height and width (`uint32`), channels (`int8`), big-endian |
| Ciphertext | H × W × 3 | Encrypted RGB pixels |
| Tag | 32 | HMAC-SHA256 over all previous fields |

Decryption checks the password is not empty, then the magic value, minimum length, dimensions, and exact file size. It then verifies the HMAC, and only after that decrypts the pixels.

## Run it

Requires Python 3.10 or newer.

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open <http://localhost:8501>.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests cover pixel-exact round trips, randomized output, wrong and empty passwords, a single-bit change in every field of the file, truncated and extended files, PNG/BMP conversion, and opening a file written by the original version of the code.

## Project structure

```
app.py                  Streamlit user interface
crypto_core.py          Key derivation, encryption, authentication, file format
tests/test_crypto.py    Unit tests
.github/workflows/      CI: syntax check and unit tests
```

## Security scope and limitations

- This is an educational project. It has not had an external cryptographic audit, so do not rely on it to protect sensitive images.
- Protection against offline guessing depends on the strength of the password. A forgotten password cannot be recovered.
- The image dimensions are authenticated but not encrypted, so anyone with the file can read them.
- Only RGB pixels are stored. Transparency, animation, and metadata such as EXIF are dropped.
- The magic value says `ITCS321` although the course code is ITCS312. It is kept so that existing `.itcs312` files still open.

## My role and contribution

**Perawis Buranasing (Dew)** developed the system end to end: the key derivation and encryption scheme, the file format, the Streamlit interface, and the tests.

## Academic context

ITCS312 Computer and Communication Security, Faculty of ICT, Mahidol University (Group 14, Section 3). Teammates: Chanikarn Kaewkomut and Tanyarat Suksuwan.
