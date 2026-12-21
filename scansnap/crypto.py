"""Field encryption of the ScanSnap network-folder profile.

user and password are base64(AES-256-CBC(PKCS7(text))) with a fixed key and IV
that ScanSnap Home embeds (the same in every install; the scanner's firmware
decrypts with them). They are built in below for interoperability with
hardware you own; --key-file/--iv-file or the environment override them. The
cipher is deterministic, so equal input gives equal blobs, which is what lets
`apply` tell "unchanged" from "changed".
"""

import base64
import os

KEY_ENV = "SCANSNAP_AES_KEY"  # 64 hex characters (32 bytes)
IV_ENV = "SCANSNAP_AES_IV"  # 32 hex characters (16 bytes)

# ScanSnap Home's constants (ASCII); verified against captured profiles
# (test_scansnap.TestCrypto.test_builtin_key_matches_capture).
SCANSNAP_HOME_KEY = b"bU6XU0idLaIUascD74CS25i1qZfmJENj"
SCANSNAP_HOME_IV = b"X3t1j8XTG08KDhW8"


class CryptoError(Exception):
    pass


def _cipher(key, iv):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as e:  # pragma: no cover - environment dependent
        raise CryptoError("the 'cryptography' package is required") from e
    if len(key) != 32 or len(iv) != 16:
        raise CryptoError("key must be 32 bytes and iv 16 bytes")
    return Cipher(algorithms.AES(key), modes.CBC(iv))


def encrypt_field(text, key, iv):
    from cryptography.hazmat.primitives import padding

    padder = padding.PKCS7(128).padder()
    data = padder.update(text.encode("utf-8")) + padder.finalize()
    enc = _cipher(key, iv).encryptor()
    return base64.b64encode(enc.update(data) + enc.finalize()).decode("ascii")


def decrypt_field(blob, key, iv):
    from cryptography.hazmat.primitives import padding

    try:
        raw = base64.b64decode(blob, validate=True)
        dec = _cipher(key, iv).decryptor()
        data = dec.update(raw) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(data) + unpadder.finalize()).decode("utf-8")
    except CryptoError:
        raise
    except ValueError as e:
        raise CryptoError("blob does not decrypt with this key/iv") from e


def load_key_material(key_hex=None, iv_hex=None, env=None):
    """Key and IV from arguments or the environment (hex), else ScanSnap Home's."""
    env = os.environ if env is None else env
    key_hex = key_hex or env.get(KEY_ENV)
    iv_hex = iv_hex or env.get(IV_ENV)
    if not key_hex and not iv_hex:
        return SCANSNAP_HOME_KEY, SCANSNAP_HOME_IV
    if not key_hex or not iv_hex:
        raise CryptoError(f"give both key and iv ({KEY_ENV}/{IV_ENV} or --key-file/--iv-file)")
    try:
        return bytes.fromhex(key_hex.strip()), bytes.fromhex(iv_hex.strip())
    except ValueError as e:
        raise CryptoError("key and iv must be hex") from e
