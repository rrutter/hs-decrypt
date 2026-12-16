"""PS3 SELF (signed ELF) -> ELF, the way RPCS3's unself.cpp does it (Python port, same steps).

SCE header -> extended header -> program identification (type: 4 = application, 8 = NPDRM) ->
ELF header, program headers, section headers, supplemental headers (type 3 = NPDRM) ->
metadata info (NPDRM layer with the klicensee if any, then AES-256-CBC with the type/revision key)
-> metadata header, section headers and data keys (AES-128-CTR) -> each encrypted section
(AES-128-CTR with its own key and iv), zlib-inflated if compressed -> written at its segment's offset.
"""
import json, os, struct, zlib

from Crypto.Cipher import AES
from Crypto.Util import Counter

KEY_APP, KEY_NPDRM = 4, 8


class SelfError(Exception):
    pass


_KEYS = None


def keys():
    global _KEYS
    if _KEYS is None:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.json"), encoding="utf-8") as f:
            _KEYS = json.load(f)
    return _KEYS


def _ctr(key, iv, data):
    c = AES.new(key, AES.MODE_CTR, counter=Counter.new(128, initial_value=int.from_bytes(iv, "big")))
    return c.decrypt(data)


def _self_key(ptype, revision):
    table = {KEY_APP: "app", KEY_NPDRM: "npdrm"}.get(ptype)
    if not table:
        raise SelfError("program type %d is not a game EBOOT (application or NPDRM)" % ptype)
    for k in keys()[table]:
        if k["revision"] == revision:
            return bytes.fromhex(k["erk"]), bytes.fromhex(k["riv"])
    raise SelfError("no %s key for revision 0x%X" % (table, revision))


def decrypt_self(data, klicensee=None):
    data = bytes(data)
    if data[:4] == b"\x7fELF":
        return data                                   # already an ELF
    if data[:4] != b"SCE\0":
        raise SelfError("not a SELF (no SCE header)")
    _magic, _hver, flags, _stype, meta, hsize, _esize = struct.unpack_from(">IIHHIQQ", data, 0)
    (_extver, progid_off, ehdr_off, phdr_off, shdr_off, segext_off, _ver_off,
     supp_off, supp_size, _pad) = struct.unpack_from(">10Q", data, 0x20)
    if flags & 0x8000:
        raise SelfError("a debug SELF; not a retail game EBOOT")
    _auth, _vendor, ptype, _sver, _ppad = struct.unpack_from(">QIIQQ", data, progid_off)

    ehdr = data[ehdr_off:ehdr_off + 0x40]
    if ehdr[:4] != b"\x7fELF" or ehdr[4] != 2:
        raise SelfError("only 64-bit ELF EBOOTs are handled")
    e_phoff, e_shoff = struct.unpack_from(">QQ", ehdr, 0x20)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(">HHHH", ehdr, 0x36)
    phdrs = [data[phdr_off + i * 56: phdr_off + (i + 1) * 56] for i in range(e_phnum)]
    shdrs = [data[shdr_off + i * 64: shdr_off + (i + 1) * 64] for i in range(e_shnum)] if shdr_off else []

    # supplemental headers: an NPDRM one carries the licence type
    npd_license = None
    pos, end = supp_off, supp_off + supp_size
    while pos < end:
        t, size, _nxt = struct.unpack_from(">IIQ", data, pos)
        if size == 0:
            break
        if t == 3:
            npd_license = struct.unpack_from(">I", data, pos + 16 + 8)[0]
        pos += size

    info_off = 0x20 + meta
    info = data[info_off:info_off + 0x40]
    if npd_license is not None:
        if npd_license == 3:                          # free licence: the public default klicensee
            klic = bytes.fromhex(keys()["np_klic_free"]) if klicensee is None else klicensee
        elif klicensee is not None:
            klic = klicensee
        else:
            raise SelfError("an NPDRM EBOOT with a paid licence; it needs the licence file (RAP)")
        npdrm_key = AES.new(bytes.fromhex(keys()["np_klic_key"]), AES.MODE_ECB).decrypt(klic)
        info = AES.new(npdrm_key, AES.MODE_CBC, iv=bytes(16)).decrypt(info)
    erk, riv = _self_key(ptype, flags)
    info = AES.new(erk, AES.MODE_CBC, iv=riv).decrypt(info)
    mkey, kpad, miv, ipad = info[0:16], info[16:32], info[32:48], info[48:64]
    if kpad[0] != 0 or ipad[0] != 0:
        raise SelfError("the metadata did not decrypt (wrong key, or a damaged EBOOT)")

    heads = _ctr(mkey, miv, data[info_off + 0x40:hsize])
    _sig_len, _u1, nsec, nkeys, _opt, _u2, _u3 = struct.unpack_from(">QIIIIII", heads, 0)
    secs = [struct.unpack_from(">QQIIIIIIII", heads, 0x20 + i * 0x30) for i in range(nsec)]
    kbase = 0x20 + nsec * 0x30
    dkeys = [heads[kbase + i * 16: kbase + (i + 1) * 16] for i in range(nkeys)]

    out = bytearray(ehdr)
    def put(off, b):
        if len(out) < off + len(b):
            out.extend(bytes(off + len(b) - len(out)))
        out[off:off + len(b)] = b

    for (doff, dsize, stype, pidx, _hashed, _sha, enc, kidx, ividx, comp) in secs:
        if stype != 2:                                 # only program segments are written (as RPCS3)
            continue
        if enc == 3:
            if kidx >= nkeys or ividx >= nkeys:
                raise SelfError("section key out of range")
            buf = _ctr(dkeys[kidx], dkeys[ividx], data[doff:doff + dsize])
        else:
            buf = data[doff:doff + dsize]
        ph = phdrs[pidx]
        p_offset, = struct.unpack_from(">Q", ph, 8)
        p_filesz, = struct.unpack_from(">Q", ph, 32)
        if comp == 2:
            buf = zlib.decompress(buf)
            if len(buf) > p_filesz:
                raise SelfError("a segment inflates past its size")
        put(p_offset, buf)
    if shdr_off:
        put(e_shoff, b"".join(shdrs))
    if phdrs:
        put(e_phoff, b"".join(phdrs))
    return bytes(out)
