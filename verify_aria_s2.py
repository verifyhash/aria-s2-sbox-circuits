#!/usr/bin/env python3
"""Standalone zero-dependency verifier for VerifyHash ARIA S2 S-box Boolean circuits.

Verifies every JSON and SLP circuit in circuits/ exhaustively across all 256 inputs
against the official RFC 5794 / KS X 1213 ARIA S-box type 2 table (and verifies exact
algebraic GF(2^8) x^247 = (x^-1)^8 equivalence), checks exact gate counts, depth,
AND-depth, zero dead gates, and runs must-fail mutation controls.
"""

import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Official RFC 5794 Section 2.1.2 ARIA S-box Type 2 (S2) table
RFC5794_S2 = [
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
]


def _gf_mul_11b(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _gf_inv_11b(a: int) -> int:
    if a == 0:
        return 0
    r, base, e = 1, a, 254
    while e > 0:
        if e & 1:
            r = _gf_mul_11b(r, base)
        base = _gf_mul_11b(base, base)
        e >>= 1
    return r


def _check_algebraic_s2():
    # S2(x) = B(x^247) ^ 0xE2 = L_out(x^-1) ^ 0xE2 since x^247 = (x^-1)^8 in GF(2^8)
    lout_cols = (0xAC, 0xFD, 0xC6, 0x83, 0x26, 0xA7, 0xFB, 0x5F)
    for x in range(256):
        iv = _gf_inv_11b(x)
        y = 0xE2
        for j in range(8):
            if (iv >> j) & 1:
                y ^= lout_cols[j]
        assert y == RFC5794_S2[x], f"Algebraic S2 check failed at {x}"


_check_algebraic_s2()


def eval_circuit(gates, outputs):
    n = len(gates)
    vals = [0] * (8 + n)
    dep = [0] * (8 + n)
    ad = [0] * (8 + n)
    for i in range(8):
        bit = 7 - i
        v = 0
        for x in range(256):
            if (x >> bit) & 1:
                v |= 1 << x
        vals[i] = v
    mask256 = (1 << 256) - 1
    counts = {"AND": 0, "XOR": 0, "XNOR": 0}
    for idx, (op, a, b) in enumerate(gates):
        if not (0 <= a < 8 + idx and 0 <= b < 8 + idx):
            raise ValueError(f"Non-topological gate {idx}: {(op, a, b)}")
        dep[8 + idx] = max(dep[a], dep[b]) + 1
        ad[8 + idx] = max(ad[a], ad[b]) + (1 if op == "AND" else 0)
        if op == "AND":
            vals[8 + idx] = vals[a] & vals[b]
        elif op == "XOR":
            vals[8 + idx] = vals[a] ^ vals[b]
        elif op == "XNOR":
            vals[8 + idx] = (vals[a] ^ vals[b]) ^ mask256
        else:
            raise ValueError(f"Disallowed gate op: {op}")
        counts[op] += 1

    used = [False] * (8 + n)
    stack = list(outputs)
    while stack:
        w = stack.pop()
        if w < 8 or used[w]:
            continue
        used[w] = True
        _, a, b = gates[w - 8]
        stack.extend([a, b])
    dead = sum(1 for i in range(n) if not used[8 + i])

    mismatches = 0
    for x in range(256):
        y = 0
        for o in range(8):
            if (vals[outputs[o]] >> x) & 1:
                y |= 1 << (7 - o)
        if y != RFC5794_S2[x]:
            mismatches += 1
    gd = max(dep[o] for o in outputs)
    adep = max(ad[o] for o in outputs)
    return mismatches, counts, gd, adep, dead


def parse_slp(path):
    idx_map = {f"x{i}": i for i in range(8)}
    gates = []
    outs = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            lhs, rhs = [p.strip() for p in s.split("=")]
            if rhs.startswith("~(") and rhs.endswith(")"):
                a, b = [p.strip() for p in rhs[2:-1].split("^")]
                op = "XNOR"
            elif "&" in rhs:
                a, b = [p.strip() for p in rhs.split("&")]
                op = "AND"
            elif "^" in rhs:
                a, b = [p.strip() for p in rhs.split("^")]
                op = "XOR"
            else:
                outs[lhs] = idx_map[rhs]
                continue
            idx_map[lhs] = 8 + len(gates)
            gates.append([op, idx_map[a], idx_map[b]])
    outputs = [outs[f"y{o}"] for o in range(8)]
    return gates, outputs


def main():
    json_files = sorted(glob.glob(os.path.join(HERE, "circuits", "*.json")))
    if not json_files:
        print("FAIL: no circuit JSON files found", file=sys.stderr)
        return 1

    for jf in json_files:
        base = os.path.splitext(os.path.basename(jf))[0]
        sf = os.path.join(HERE, "circuits", base + ".slp")
        with open(jf, "r", encoding="utf-8") as f:
            data = json.load(f)
        mm, cnt, gd, adep, dead = eval_circuit(data["gates"], data["outputs"])
        assert mm == 0 and dead == 0, f"{base}.json failed: mm={mm}, dead={dead}"
        c = data["counts"]
        assert (
            c["AND"] == cnt["AND"]
            and c["XOR"] == cnt["XOR"]
            and c["XNOR"] == cnt["XNOR"]
            and c["NOT"] == 0
            and c["total"] == len(data["gates"])
            and c["depth"] == gd
            and c["and_depth"] == adep
        ), f"{base}.json metadata mismatch"

        slp_gates, slp_outs = parse_slp(sf)
        mm2, cnt2, gd2, adep2, dead2 = eval_circuit(slp_gates, slp_outs)
        assert mm2 == 0 and dead2 == 0, f"{base}.slp failed: mm={mm2}, dead={dead2}"
        assert (cnt2, gd2, adep2) == (cnt, gd, adep), f"{base}.slp != json"

        mut = [list(g) for g in data["gates"]]
        mut[0][0] = "XNOR" if mut[0][0] == "XOR" else "XOR"
        mm_mut, *_ = eval_circuit(mut, data["outputs"])
        assert mm_mut > 0, f"{base} mutation control failed!"

        print(
            f"[PASS] {base}: {len(data['gates'])}g "
            f"({cnt['AND']}A+{cnt['XOR']}X+{cnt['XNOR']}XN, 0 NOT) "
            f"d={gd} AD={adep} 256/256 OK (JSON+SLP+mutation)"
        )
    print(f"ALL {len(json_files)} ARIA S2 CIRCUITS VERIFIED 256/256.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
