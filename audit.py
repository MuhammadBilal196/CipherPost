"""Persistent, single-writer teaching ledger. Validate before and after appending."""
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
from transfer import canonical, digest

GENESIS = "0" * 64


def validate(blocks):
    if not isinstance(blocks, list):
        raise ValueError("Expected a list of blocks.")
    previous = GENESIS
    for index, block in enumerate(blocks, 1):
        if not isinstance(block, dict) or block.get("index") != index:
            raise ValueError(f"Block {index} has an invalid position.")
        if block.get("previous") != previous:
            raise ValueError(f"Block {index} has a broken link.")
        payload = {k: v for k, v in block.items() if k != "hash"}
        previous = digest(canonical(payload))
        if previous != block.get("hash"):
            raise ValueError(f"Block {index} has a hash mismatch.")
    return previous


class Ledger:
    def __init__(self, path):
        self.path = Path(path)
        self.head = None
        if not self.path.exists():
            self.head = GENESIS

    def read(self):
        records = json.loads(self.path.read_text("utf-8")) if self.path.exists() else []
        current = validate(records)
        if self.head is not None and current != self.head:
            raise ValueError("Ledger head changed outside this session.")
        self.head = current
        return records

    def append(self, event, header):
        records = self.read()
        block = {k: header[k] for k in ("id", "sender", "receiver", "filename",
                                        "sha256", "cipher", "method", "size")}
        block.update(index=len(records)+1, previous=self.head, event=event,
                     utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        block["hash"] = digest(canonical(block))
        records.append(block)
        head = validate(records)
        self.path.parent.mkdir(exist_ok=True, parents=True)
        temporary = self.path.with_suffix("." + secrets.token_hex(8) + ".tmp")
        temporary.write_text(json.dumps(records, indent=2), encoding="utf-8")
        temporary.replace(self.path)
        self.head = head
        return block
