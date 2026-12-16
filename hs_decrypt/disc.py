"""Encrypted PS3 disc images (raw rips): the disc key and sector decryption.

The disc's encrypted regions are AES-128-CBC per 2048-byte sector, keyed with the disc key, the
IV being the sector number (big-endian) in the last four bytes of a zero block. The disc key comes
from a .dkey file (32 hex digits, or 16 raw bytes), as published by the redump project for each
disc, saved next to the .iso with the same name (game.iso -> game.dkey) or any single .dkey there.

NOT YET CHECKED against a real encrypted Heavenly Sword rip (none on hand, Dec 16): round trips only.
"""
import glob, os

from Crypto.Cipher import AES

SECTOR = 2048


def load_disc_key(iso_path):
    base = os.path.splitext(iso_path)[0]
    cands = [base + ".dkey", base + ".DKEY"]
    near = glob.glob(os.path.join(os.path.dirname(os.path.abspath(iso_path)), "*.dkey"))
    if len(near) == 1:
        cands.append(near[0])
    for c in cands:
        if os.path.isfile(c):
            raw = open(c, "rb").read()
            txt = raw.strip()
            if len(txt) == 32:
                try:
                    return bytes.fromhex(txt.decode("ascii"))
                except ValueError:
                    pass
            if len(raw) == 16:
                return raw
    return None


def _iv(lba):
    return bytes(12) + lba.to_bytes(4, "big")


def decrypt_iso_sectors(data, first_lba, key):
    out = bytearray(len(data))
    for i in range(0, len(data), SECTOR):
        lba = first_lba + i // SECTOR
        out[i:i + SECTOR] = AES.new(key, AES.MODE_CBC, iv=_iv(lba)).decrypt(data[i:i + SECTOR])
    return bytes(out)


def encrypt_iso_sectors(data, first_lba, key):      # for tests only
    out = bytearray(len(data))
    for i in range(0, len(data), SECTOR):
        lba = first_lba + i // SECTOR
        out[i:i + SECTOR] = AES.new(key, AES.MODE_CBC, iv=_iv(lba)).encrypt(data[i:i + SECTOR])
    return bytes(out)
