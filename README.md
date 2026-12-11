# ARIA `S2` S-Box Boolean Circuits: 107 Gates at AND-Depth 4 & 32-AND Realization

Exhaustively verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (zero `NOT` gates, zero dead gates) implementing the **ARIA S-box Type 2 (`S2`)** (RFC 5794 / KS X 1213).

## Headline Results

| Circuit | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Architecture |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **`aria_s2_a33_ad4_g107_gd22`** | **107** | 33 | 67 | 7 | 0 | **22** | **4** | Smallest AND-depth-4 circuit in this release (custom $\mathbb{F}_{2^4}$ tower basis) |
| **`aria_s2_a32_ad7_g107_gd29`** | **107** | **32** | 67 | 8 | 0 | 29 | 7 | Lowest AND count in this release (32 ANDs via 5-AND $\mathbb{F}_{2^4}$ inverter) |
| **`aria_s2_a33_ad4_g108_gd20`** | **108** | 33 | 66 | 9 | 0 | **20** | **4** | Low-depth AND-depth 4 |
| **`aria_s2_a33_ad4_g109_gd19`** | **109** | 33 | 73 | 3 | 0 | **19** | **4** | Low-depth AND-depth 4 |
| **`aria_s2_a33_ad4_g110_gd18`** | **110** | 33 | 74 | 3 | 0 | **18** | **4** | Low-depth AND-depth 4 |
| **`aria_s2_a33_ad4_g111_gd17`** | **111** | 33 | 73 | 5 | 0 | **17** | **4** | Low-depth AND-depth 4 |
| **`aria_s2_a33_ad4_g114_gd16`** | **114** | 33 | 76 | 5 | 0 | **16** | **4** | Low-depth AND-depth 4 |
| **`aria_s2_a33_ad4_g120_gd15`** | **120** | 33 | 82 | 5 | 0 | **15** | **4** | Shallowest AND-depth-4 circuit in this release (`d = 15`, 33 ANDs) |

All eight circuits are provided in both JSON (`circuits/*.json`) and straight-line program (`circuits/*.slp`) formats and pass exhaustive 256/256 verification against the official RFC 5794 `S2` table. No claim of proven lower-bound optimality is made; table notes describe the trade-offs among the released circuits.

## Algebraic Specification & Bit Order

Per RFC 5794 Section 2.1.2 (Kwon et al., ICISC 2003), ARIA `S2` is defined over the AES field $\mathbb{F}_{2^8} = \mathbb{F}_2[x]/(x^8+x^4+x^3+x+1)$ (`0x11B`) by:

$$S_2(x) = B(x^{247}) \oplus \texttt{0xE2}, \qquad 0^{247} := 0.$$

Because $247 = 255 - 8 \equiv -8 \pmod{255}$, we have $x^{247} = (x^{-1})^8$, and the Frobenius map $u \mapsto u^8$ is $\mathbb{F}_2$-linear. Folding $u \mapsto u^8$ into the output linear layer $B$ yields an exact inversion form with **identity input mapping** ($L_{\text{in}} = I$, $c_{\text{in}} = \texttt{0x00}$):

$$S_2(x) = L_{\text{out}}(x^{-1}) \oplus \texttt{0xE2},$$

where the LSB-first basis images of $L_{\text{out}}$ are `(0xAC, 0xFD, 0xC6, 0x83, 0x26, 0xA7, 0xFB, 0x5F)`. Sanity points: `S2[0x00] = 0xE2`, `S2[0x01] = 0x4E`, `S2[0x02] = 0x54`, `S2[0xFF] = 0x81`.

- **Bit convention:** MSB-first (`x0` = bit 7, ..., `x7` = bit 0; `y0` = bit 7, ..., `y7` = bit 0), matching NIST `usnistgov/Circuits`.
- **Gate basis:** Strictly 2-input `AND`, `XOR`, and `XNOR` (`~ (a ^ b)`), with `0` unary `NOT` gates.

## Literature Context

- **Kwon et al. (ICISC 2003) / RFC 5794 / KS X 1213:** Specification of the ARIA block cipher and its four S-boxes (`S1 = AES S-box`, `S2 = B(x^247) ^ 0xE2`, `X1 = S1^-1`, `X2 = S2^-1`).
- **Canright (CHES 2005) & Boyar–Peralta (SEA 2010; ePrint 2011/332 / SEC 2012; Boyar, Matthews & Peralta, J. Cryptology 2013):** Introduced the compact tower-field $\mathbb{F}_{2^8}$ inversion decomposition and the canonical 32-AND (5-AND $\mathbb{F}_{2^4}$ inverter + three 9-AND multipliers) S-box architecture (113 gates, 32 AND + 81 XOR/XNOR on the NIST AES S-box list). Because ARIA `S2` is affine-equivalent to $\mathbb{F}_{2^8}$ inversion (with identity input map after folding $x \mapsto x^8$), our circuits adapt this tower-field inversion framework to ARIA `S2`.
- **Maximov & Ekdahl (TCHES 2019(4), ePrint 2019/802):** Report compact and low-depth AES S-box circuits with both explicit 2-input gate counts and ASIC GE figures (AES-specific, not ARIA `S2`).
- **ARIA-specific circuit works (Oh, Jang & Seo, ePrint 2024/1986; Yang et al., ePrint 2023/1567; ePrint 2024/1222):** Apply Boyar–Peralta-style tower-field decompositions to ARIA S-boxes (including `S2`) primarily targeting quantum CNOT/Toffoli/depth metrics rather than classical 2-input `{AND, XOR, XNOR}` straight-line programs.
- Neither NIST `usnistgov/Circuits` nor `Joe-b-20/xor-circuit-research` currently lists classical ARIA `S2` S-box circuits.

## Reproducibility & Verification

```bash
sha256sum -c SHA256SUMS
python3 verify_aria_s2.py
```

## License

MIT License. See `LICENSE`.
