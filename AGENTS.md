# Repository instructions

- Use English for source code, comments, tests, documentation, and commit messages.
- RTL is Verilog-2001. Sequential logic uses `always @(posedge clk)`.
- Preserve the separate `matched/` and `area/` architectures; do not cross-instantiate them.
- Keep all external handshakes registered and advance state only on accepted transfers.
- Do not add TLS, SoC, persona, RP, DPR, board, or software orchestration logic.
- Run both KAT profiles and both 100 MHz OOC profiles before claiming a release.
- Use explicit source manifests. Generated Vivado projects and logs are not repository sources.
