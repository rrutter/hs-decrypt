#!/usr/bin/env python3
"""Make hs_decrypt/keys.json from RPCS3's public key vault source (rpcs3/Crypto/key_vault.cpp + .h).

    import_keys.py <key_vault.cpp> <key_vault.h> <out keys.json>

Takes only what a PS3 game's EBOOT needs: the application (APP) and NPDRM SELF keys by revision,
and the NPDRM klicensee constants (NP_KLIC_KEY, NP_KLIC_FREE). Everything key-related lives in this
module and nowhere else in the project (the leak scanner enforces it).
"""
import json, re, sys


def table(cpp, name):
    out = []
    for m in re.finditer(r'%s\.emplace_back\(\s*0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+),\s*\w+,\s*'
                         r'"([0-9A-Fa-f]*)",\s*"([0-9A-Fa-f]*)"' % re.escape(name), cpp):
        out.append({"revision": int(m.group(3), 16), "erk": m.group(4).upper(), "riv": m.group(5).upper()})
    return out


def const16(h, name):
    m = re.search(r'%s\[0x10\]\s*=\s*\{([^}]*)\}' % re.escape(name), h)
    vals = [int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', m.group(1))]
    assert len(vals) == 16, name
    return bytes(vals).hex().upper()


def main():
    cpp = open(sys.argv[1], encoding="utf-8").read()
    h = open(sys.argv[2], encoding="utf-8").read()
    keys = {"_source": "RPCS3 rpcs3/Crypto/key_vault.cpp and key_vault.h (public)",
            "app": table(cpp, "sk_APP_arr"), "npdrm": table(cpp, "sk_NPDRM_arr"),
            "np_klic_key": const16(h, "NP_KLIC_KEY"), "np_klic_free": const16(h, "NP_KLIC_FREE")}
    assert keys["app"] and keys["npdrm"]
    with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=1)
    print("app keys %d, npdrm keys %d" % (len(keys["app"]), len(keys["npdrm"])))


if __name__ == "__main__":
    main()
