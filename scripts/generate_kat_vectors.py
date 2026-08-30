"""Independent SHA384 software oracle; emits TB-only Verilog stimulus.

RFC 4231 TC1 is independently asserted. HKDF uses RFC 5869 construction
with SHA384, not a claim that RFC 5869 publishes these SHA384 values.
The final chain uses externally encoded labels and tests only generic primitives.
"""
import hashlib
import hmac
import sys
from pathlib import Path


def mac(key, msg):
    return hmac.digest(key, msg, "sha384")


def label_info(label, context=b"", length=48):
    label = b"tls13 " + label
    return length.to_bytes(2, "big") + bytes([len(label)]) + label + bytes([len(context)]) + context


def main(destination):
    lines = ["// Generated test-only oracle: Python hashlib/hmac SHA384."]
    cases = 0

    def data(value):
        lines.append("clear_tx;")
        lines.extend(f"tx_mem[{i}] = 8'h{byte:02x};" for i, byte in enumerate(value))

    def load(key, ctx=1):
        data(key)
        lines.append(f"load_context({ctx}, {len(key)});")

    def crypto(op, msg, expected, name, ctx=1, out_len=None):
        nonlocal cases
        if out_len is None:
            out_len = len(expected)
        expected = expected[:out_len].ljust(48, b"\0")
        data(msg)
        lines.append(f'run_crypto(6\'h{op:02x}, {ctx}, {len(msg)}, {out_len}, 384\'h{expected.hex()}, "{name}");')
        cases += 1

    for length in [0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 513]:
        msg = bytes(i % 256 for i in range(length))
        crypto(1, msg, hashlib.sha384(msg).digest(), f"SHA_BOUNDARY_{length}", ctx=0)
    crypto(1, b"abc", hashlib.sha384(b"abc").digest(), "SHA_ABC", ctx=0)

    key, msg = b"\x0b" * 20, b"Hi There"
    assert mac(key, msg).hex() == "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
    load(key)
    crypto(2, msg, mac(key, msg), "HMAC_RFC4231_TC1")
    for length in [0, 1, 48, 64, 65, 127, 128]:
        key = bytes(range(length))
        load(key, length % 4)
        for msg in [b"", bytes(range(137))]:
            crypto(2, msg, mac(key, msg), f"HMAC_KEY_{length}_MSG_{len(msg)}", ctx=length % 4)

    salt, ikm = bytes(range(13)), b"\x0b" * 22
    prk = mac(salt, ikm)
    load(salt, 2)
    crypto(3, ikm, prk, "HKDF_EXTRACT_SHA384", ctx=2)
    load(prk, 3)
    for length in [0, 1, 2, 3, 4, 10, 13, 63, 64, 65, 79, 80]:
        info = bytes((240 + i) % 256 for i in range(length))
        for out_len in [1, 16, 32, 48]:
            crypto(4, info, mac(prk, info + b"\x01"), f"HKDF_EXPAND_INFO_{length}_OUT_{out_len}", ctx=3, out_len=out_len)

    # Deterministic multi-stage primitive chain; labels and digests are supplied externally.
    psk = bytes(range(32))
    zeros = bytes(48)
    early = mac(zeros, psk)
    load(zeros)
    crypto(3, psk, early, "CHAIN_EARLY_SECRET")
    info = label_info(b"derived", hashlib.sha384(b"").digest())
    load(early)
    derived = mac(early, info + b"\x01")
    crypto(4, info, derived, "CHAIN_DERIVED_SECRET")
    load(derived)
    hs = mac(derived, zeros)
    crypto(3, zeros, hs, "CHAIN_HANDSHAKE_SECRET")
    transcript = b"deterministic ClientHello and ServerHello fixture"
    th = hashlib.sha384(transcript).digest()
    crypto(1, transcript, th, "CHAIN_TRANSCRIPT_HASH", ctx=0)
    for name in [b"c hs traffic", b"s hs traffic"]:
        load(hs)
        info = label_info(name, th)
        traffic = mac(hs, info + b"\x01")
        crypto(4, info, traffic, "CHAIN_" + name.decode().replace(" ", "_"))
        load(traffic)
        for label, length in [(b"key", 32), (b"iv", 12), (b"finished", 48)]:
            info = label_info(label, length=length)
            result = mac(traffic, info + b"\x01")
            crypto(4, info, result, "CHAIN_" + name.decode().replace(" ", "_") + "_" + label.decode(), out_len=length)
            if label == b"finished":
                load(result)
                crypto(2, th, mac(result, th), "CHAIN_FINISHED_VERIFY_DATA")
                load(traffic)

    lines.append(f'if (kat_count != {cases}) fail_now("kat_count");')
    lines.append(f'$display("SHA384_DONOR_KAT_COUNT=%0d", kat_count);')
    Path(destination).write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"SHA384_DONOR_ORACLE_CASES={cases}")


if __name__ == "__main__":
    main(sys.argv[1])
