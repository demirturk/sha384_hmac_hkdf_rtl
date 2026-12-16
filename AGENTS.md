# Repository instructions

- Use English for source code, comments, tests, documentation, and commit messages.
- RTL is Verilog-2001. Sequential logic uses `always @(posedge clk)`.
- Preserve the separate `matched/` and `area/` architectures; do not cross-instantiate them.
- Keep all external handshakes registered and advance state only on accepted transfers.
- Do not add TLS, SoC, persona, RP, DPR, board, or software orchestration logic.
- Run both KAT profiles and both 100 MHz OOC profiles before claiming a release.
- Use explicit source manifests. Generated Vivado projects and logs are not repository sources.


## Central evidence registry

For every task that consumes or produces design artifacts, follow [the evidence registry workflow](docs/workflow/EVIDENCE_REGISTRY.md). Consult existing records at intake. Before handoff, register new or changed inputs, outputs, donors, baselines, measurements and reproduction dependencies with task and revision provenance. Report unresolved paths and pending registration. Preserve original evidence and all unreviewed files. An index entry, matching digest, failed attempt or replacement never authorizes removal. Keep machine-specific inventories and absolute private paths out of Git.
