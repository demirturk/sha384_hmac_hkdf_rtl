#!/usr/bin/env python3
"""Static release audit for the reusable SHA-384 donor repository."""

from __future__ import annotations

import csv
import hashlib
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    raise SystemExit(f"SHA384_DONOR_AUDIT_FAIL={message}")


rtl_files = sorted((ROOT / "rtl").rglob("*.v")) + sorted((ROOT / "rtl").rglob("*.vh"))
rtl_text = "\n".join(path.read_text(encoding="utf-8") for path in rtl_files)

for token in ("wp9", "cp1", "persona", "tls_v28", "rm_hs", "rm_app"):
    if re.search(token, rtl_text, re.IGNORECASE):
        fail(f"FORBIDDEN_RTL_TOKEN:{token}")

matched_text = "\n".join(
    path.read_text(encoding="utf-8") for path in sorted((ROOT / "rtl" / "matched").glob("*.v"))
)
area_text = "\n".join(
    path.read_text(encoding="utf-8") for path in sorted((ROOT / "rtl" / "area").glob("*.v"))
)
if "sha384_area_" in matched_text or "sha384_matched_" in area_text:
    fail("ARCHITECTURE_CROSS_INSTANTIATION")

required = {
    "matched_round_terminal": (matched_text, r"7'd79"),
    "matched_digest_width": (matched_text, r"\[383:0\]"),
    "area_round_terminal": (area_text, r"round_index_reg\s*==\s*79"),
    "area_digest_width": (area_text, r"\[383:0\]"),
    "area_registered_microstages": (area_text, r"ROUND_PREP"),
}
for name, (text, pattern) in required.items():
    if not re.search(pattern, text):
        fail(name)

mapping_path = ROOT / "docs" / "source_mapping.csv"
with mapping_path.open(newline="", encoding="utf-8") as handle:
    rows = list(csv.DictReader(handle))
if len(rows) != 12:
    fail(f"SOURCE_MAPPING_ROWS:{len(rows)}")
for row in rows:
    destination = ROOT / row["destination_path"]
    if not destination.is_file():
        fail(f"DESTINATION_MISSING:{row['destination_path']}")
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    if digest != row["destination_sha256"]:
        fail(f"DESTINATION_HASH:{row['destination_path']}")

kat_script = (ROOT / "scripts" / "generate_kat_vectors.py").read_text(encoding="utf-8")
for oracle in ("hashlib.sha384", "hmac.digest"):
    if oracle not in kat_script:
        fail(f"ORACLE_MISSING:{oracle}")

print(f"SHA384_DONOR_AUDIT_RTL_FILES={len(rtl_files)}")
print(f"SHA384_DONOR_AUDIT_MAPPING_ROWS={len(rows)}")
print("SHA384_DONOR_AUDIT_PASS")
