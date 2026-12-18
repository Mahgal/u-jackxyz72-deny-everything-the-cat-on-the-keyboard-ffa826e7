#!/usr/bin/env python3
"""Deny Everything: The Cat on the Keyboard.

Writes the finished one-frame picture (assets/entry.png, 1024x1024) to
/output/entry.png after checking the PNG gate: whole PNG, exactly
1024x1024, at most 1 MiB. The picture: a chubby orange tabby sprawled
across a keyboard, one paw still planted on the keys, the other raised
in denial, huge innocent eyes, gibberish glowing on the monitor behind.
"""
import binascii
import os
import struct
import sys

MAX_BYTES = 1_048_576
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def load_entry() -> bytes:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "assets", "entry.png"), "rb") as fh:
        data = fh.read()
    if len(data) > MAX_BYTES:
        raise SystemExit(f"entry.png is {len(data)} bytes, over the 1 MiB gate")
    if not data.startswith(PNG_MAGIC):
        raise SystemExit("entry.png is not a PNG")
    # IHDR is the first chunk: width and height are big-endian uint32
    # at byte offsets 16 and 20.
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (1024, 1024):
        raise SystemExit(f"entry.png is {width}x{height}, gate wants 1024x1024")
    if b"IEND" not in data[-32:]:
        raise SystemExit("entry.png has no IEND trailer")
    # Walk every chunk and verify its CRC, so a truncated or corrupted
    # asset fails loudly here instead of at the gate.
    offset = len(PNG_MAGIC)
    while offset + 8 <= len(data):
        (length,) = struct.unpack(">I", data[offset:offset + 4])
        chunk = data[offset + 4:offset + 8 + length]
        (crc_stored,) = struct.unpack(
            ">I", data[offset + 8 + length:offset + 12 + length])
        if binascii.crc32(chunk) & 0xFFFFFFFF != crc_stored:
            raise SystemExit(f"entry.png chunk at {offset} fails CRC")
        offset += 12 + length
        if chunk[:4] == b"IEND":
            break
    return data


def main() -> None:
    data = load_entry()
    out_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "/output")
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError:
        out_dir = "output"
        os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "entry.png"), "wb") as fh:
        fh.write(data)
    print(f"wrote {len(data)} bytes to {out_dir}/entry.png", file=sys.stderr)


if __name__ == "__main__":
    main()
