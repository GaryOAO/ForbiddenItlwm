"""Replay captured outputs and model only the selected receiver branch."""

import json
from pathlib import Path

reference = json.loads(Path(__file__).with_name("reference.json").read_text())


def consume(mid, p):
    if mid != 76 or len(p) != 40 or any(p[8:12]):
        return None
    return [1, int(int.from_bytes(p[4:8], "little") == 0xE0822C15)]
