import io

import streamlit as st
from PIL import Image

from crypto_core import (
    array_to_image,
    decrypt_image_blob,
    encrypt_image_blob,
    image_to_array,
    to_bmp_bytes,
    to_png_bytes,
)

ENCRYPT_MODE = "Save file (Encrypt)"
DECRYPT_MODE = "Open file (Decrypt)"


def load_rgb_image(data: bytes) -> Image.Image | None:
    """Open uploaded bytes as an RGB image, or return None if that fails."""
    try:
        return Image.open(io.BytesIO(data)).convert("RGB")
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return None


def image_download_buttons(img: Image.Image, base_name: str, verb: str) -> None:
    """Show PNG and BMP download buttons side by side."""
    left, right = st.columns(2, gap="small")
    left.download_button(
        f"{verb} PNG",
        data=to_png_bytes(img),
        file_name=f"{base_name}.png",
        mime="image/png",
        width="stretch",
    )
    right.download_button(
        f"{verb} BMP",
        data=to_bmp_bytes(img),
        file_name=f"{base_name}.bmp",
        mime="image/bmp",
        width="stretch",
    )


def encrypt_view(password: str) -> None:
    upload = st.file_uploader("Upload an image", type=None)
    if upload is None:
        return
    if not password:
        st.warning("Please enter a password to encrypt this image.")
        return

    img = load_rgb_image(upload.getvalue())
    if img is None:
        st.error("This file could not be opened as an image.")
        return

    st.subheader("Original Image")
    st.image(img, width="stretch")

    blob, noise = encrypt_image_blob(image_to_array(img), password)

    st.subheader("Encrypted Preview")
    st.image(noise, width="stretch")

    st.download_button(
        "Save as Encrypted File (.itcs312)",
        data=blob,
        file_name=f"{upload.name.rsplit('.', 1)[0]}.itcs312",
        mime="application/octet-stream",
        width="stretch",
    )


def decrypt_view(password: str) -> None:
    upload = st.file_uploader("Upload an image or .itcs312 file", type=None)
    if upload is None:
        return
    data = upload.getvalue()

    if upload.name.lower().endswith(".itcs312"):
        if not password:
            st.warning("Please enter a password to decrypt this .itcs312 file.")
            return
        try:
            img = array_to_image(decrypt_image_blob(data, password))
        except ValueError as error:
            st.error(f"Decryption failed: {error}")
            return
        st.subheader("Decrypted Image")
        st.image(img, width="stretch")
        image_download_buttons(img, "decrypted", "Download")
        return

    img = load_rgb_image(data)
    if img is None:
        st.error("This file is neither an image nor a valid .itcs312 file.")
        return
    st.subheader("Normal Image (Not Encrypted)")
    st.image(img, width="stretch")
    image_download_buttons(img, upload.name.rsplit(".", 1)[0], "Save as")


st.set_page_config(page_title="Secured Image Browser", layout="centered")
st.title("Secured Image Browser")

mode = st.radio("Mode", [ENCRYPT_MODE, DECRYPT_MODE], horizontal=True)
password = st.text_input("Password", type="password")

if mode == ENCRYPT_MODE:
    encrypt_view(password)
else:
    decrypt_view(password)
