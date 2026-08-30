# SHA-384 / HMAC-SHA384 / HKDF-SHA384 RTL

Reusable Verilog-2001 crypto services with two deliberately independent architectures:

- `matched/`: throughput-oriented SHA-384 core and the validated shared SHA service schedule.
- `area/`: serialized timing-closed SHA-384 microstages, sequential ipad/opad/HKDF processing, and synchronous context RAM.

Both top levels expose the same registered request, AXI-stream-like input/output, response, abort, and service-status interface. They implement:

- SHA-384;
- HMAC-SHA384 with context-loaded keys;
- HKDF-Extract-SHA384;
- the first HKDF-Expand-SHA384 block, with 1..48 output bytes.

This is a primitive crypto donor. It intentionally contains no TLS state machine, label encoder, Binder/Finished controller, persona shell, RP boundary, SoC manager, or software API.

## Top modules

| Architecture | Top module | Design intent |
|---|---|---|
| MATCHED | `sha384_hmac_hkdf_matched_service` | Preserve the validated matched SHA datapath and shared service FSM |
| AREA | `sha384_hmac_hkdf_area_service` | Preserve the validated serialized microstage datapath and RAM-backed contexts |

Command encodings are in `rtl/common/sha384_service_defs.vh`. Context IDs 0..3 are supported by the default configuration. All payload bytes occupy contiguous low lanes; output is held stable under backpressure.

## Verification

The test generator uses Python `hashlib` and `hmac` as an independent oracle. Each architecture passes 99 KATs covering SHA boundary lengths, RFC 4231 HMAC, HMAC key/message boundaries, HKDF Extract, HKDF Expand info/output boundaries, and a deterministic multi-stage primitive chain. Eight protocol-negative cases, active abort, output/response stalls, and exact transfer conservation are also checked.

```powershell
vivado -mode batch -source flows/run_kats.tcl -tclargs E:/V/builds/sha384_kats
vivado -mode batch -source flows/run_ooc.tcl -tclargs E:/V/builds/sha384_ooc
```

Build roots must not already exist. OOC synthesis targets `xc7a100tcsg324-1` at 100 MHz with explicit source lists and no hierarchy flattening.

## Frozen baseline

The initial donor extraction is derived from `demirturk/tls_aware_dpr_soc` commit `733bf5fd6b56e25117191b8c6216a179c77efd5c`, plus the small controller/helper provenance recorded in `docs/source_mapping.csv`. Genericization renamed modules and metadata, removed fixed persona/capability outputs, and removed empty diagnostic-only stubs. It did not redesign either crypto datapath or tune the synthesis result.

See `docs/VALIDATION.md` for the preserved baseline results and the reference comparison.
