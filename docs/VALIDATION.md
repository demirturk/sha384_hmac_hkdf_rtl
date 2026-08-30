# Initial donor validation

## Behavioral gate

Vivado 2025.2 XSim passed independently for both architectures.

| Metric | MATCHED | AREA |
|---|---:|---:|
| Oracle KATs | 99 | 99 |
| Protocol negatives | 8 | 8 |
| Accepted requests/responses | 130 / 130 | 130 / 130 |
| Input/output beats | 473 / 231 | 473 / 231 |
| Output/response stall events | 231 / 130 | 231 / 130 |
| Final marker | PASS | PASS |

The architecture-specific negatives respect the frozen implementations: MATCHED limits HKDF info to 80 bytes and clears context storage on abort; AREA admits generic info up to `MAX_INPUT_BYTES` and preserves explicitly loaded context metadata while clearing transient command/result state.

## 100 MHz OOC synthesis

Part: `xc7a100tcsg324-1`. Clock period: 10.000 ns. Hierarchy flattening: none.

| Architecture | LUT | Logic LUT | LUTRAM | FF | BRAM tile | DSP | WNS | Failing setup | Black boxes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| MATCHED donor | 13,157 | 13,157 | 0 | 10,338 | 1.0 | 0 | +0.883 ns | 0 | 0 |
| MATCHED frozen reference | ~12,986 | n/a | n/a | ~10,337 | 1.0 | 0 | +0.572 ns | 0 | 0 |
| AREA donor | 5,061 | 4,677 | 384 | 4,366 | 1.5 | 0 | +1.851 ns | 0 | 0 |
| AREA frozen reference | 5,061 | 4,677 | 384 | 4,366 | 1.5 | 0 | +1.851 ns | 0 | 0 |

AREA is exact. MATCHED is +171 LUT (+1.32%), +1 FF, and has 0.311 ns more positive slack. This small generic-boundary variance is recorded rather than tuned; the datapath, BRAM count, timing closure, KAT behavior, and architecture remain preserved.

Vivado synthesis reported zero errors and zero critical warnings for both profiles. MATCHED synthesis reported zero synthesis warnings. AREA retained four known `ram_style="block"` inference warnings for `msg_words_reg`, which Vivado implements as LUTRAM; this matches the frozen AREA resource vector. Timing reporting also emits the standard OOC `HD.CLK_SRC` advisory because top-level clock-buffer placement belongs to the consuming design.

## Reproducible build roots

- KAT MATCHED: `E:/V/builds/sha384_donor_kats_r6m`
- KAT AREA: `E:/V/builds/sha384_donor_kats_r6a`
- OOC both profiles: `E:/V/builds/sha384_donor_ooc_r2`
