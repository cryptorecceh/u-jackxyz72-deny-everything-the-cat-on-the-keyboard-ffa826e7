#!/usr/bin/env python3
"""Deny Everything: The Cat on the Keyboard.

Writes one picture to /output/entry.png (JPEG bytes are accepted by the
gate: a whole PNG or JPEG, 1024x1024, at most 1 MiB).

The picture: a grey cat sits on a chunky keyboard, one paw planted on
the keys, the other raised in a solemn oath of innocence, while its
striped tail curls around and presses the glowing ENTER key. Behind
it, the monitor glows with the gibberish it just typed. The denial is
total; the tail did it.

Pure Python standard library only. The image ships beside this file as
cat.jpg; this program validates it before writing so a corrupt or
oversized asset fails loudly instead of producing an invalid entry.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "cat.jpg")
DEFAULT_OUT = "/output/entry.png"
MAX_BYTES = 1024 * 1024
WANT_W = 1024
WANT_H = 1024


def jpeg_size(data):
    """Return (width, height) parsed from JPEG SOF markers, or None."""
    if len(data) < 4 or data[0] != 0xFF or data[1] != 0xD8:
        return None
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            height = struct.unpack(">H", data[i + 5:i + 7])[0]
            width = struct.unpack(">H", data[i + 7:i + 9])[0]
            return width, height
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
        if seg_len < 2:
            return None
        i += 2 + seg_len
    return None


def load_picture(path):
    with open(path, "rb") as fh:
        data = fh.read()
    if not data:
        raise ValueError("picture file is empty")
    if len(data) > MAX_BYTES:
        raise ValueError("picture is %d bytes, over the 1 MiB gate" % len(data))
    size = jpeg_size(data)
    if size is None:
        raise ValueError("picture is not a whole JPEG")
    if size != (WANT_W, WANT_H):
        raise ValueError("picture is %dx%d, gate wants %dx%d"
                         % (size[0], size[1], WANT_W, WANT_H))
    if not data.endswith(b"\xff\xd9"):
        raise ValueError("picture is truncated (no JPEG end marker)")
    return data


def main(argv):
    out_path = os.environ.get("ENTRY_OUT") or DEFAULT_OUT
    if len(argv) > 1:
        out_path = argv[1]
    try:
        data = load_picture(SOURCE)
    except (OSError, ValueError) as exc:
        print("entry failed: %s" % exc, file=sys.stderr)
        return 1
    parent = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "wb") as fh:
        fh.write(data)
    os.replace(tmp_path, out_path)
    print("wrote %s (%d bytes, %dx%d JPEG)"
          % (out_path, len(data), WANT_W, WANT_H))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
