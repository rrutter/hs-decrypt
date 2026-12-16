# hs-decrypt

Reads the encrypted parts of a player's own PS3 copy for the
[heavenly-sword-recomp](https://github.com/rrutter/heavenly-sword-recomp) builder (it carries this
repository as the submodule `decryption`): the game's program (SELF/EBOOT.BIN to ELF) and sectors
of an encrypted disc image (with the disc's `.dkey`).

The decryption follows RPCS3's implementation; the program keys are the public ones from RPCS3's key
vault (`tools/import_keys.py` rebuilds `hs_decrypt/keys.json` from it). It holds no game data.

This module is separate on purpose: the builder works without it. Then decrypt the game once with
RPCS3 (File > Decrypt PS3 Binaries) and give the builder the resulting EBOOT.elf.

A fan project, not affiliated with Sony Interactive Entertainment or Ninja Theory. MIT licence, see
[LICENSE](LICENSE).
