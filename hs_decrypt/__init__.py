"""hs_decrypt -- the removable decryption module of the Heavenly Sword builder.

Everything that decrypts, and every key, lives in this package and nowhere else in the project.
Delete this folder and the builder falls back to asking the player for an EBOOT.elf they made
themselves (RPCS3's "Decrypt PS3 Binaries"). It only ever works on the player's own copy, on the
player's own machine; nothing it makes is uploaded or shared.

    decrypt_self(data: bytes) -> bytes           EBOOT.BIN (disc APP SELF or NPDRM free-licence SELF) -> ELF
    load_disc_key(iso_path) -> bytes | None      the disc key from a .dkey file next to the image
    decrypt_iso_sectors(data, first_lba, key)    decrypt whole 2048-byte sectors of an encrypted disc image

Key source: RPCS3's public key vault (tools/import_keys.py writes keys.json).
"""
from .self_file import decrypt_self, SelfError  # noqa: F401
from .disc import load_disc_key, decrypt_iso_sectors  # noqa: F401

__version__ = "0.1.0"
