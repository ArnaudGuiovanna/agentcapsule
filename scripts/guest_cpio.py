"""Read the uncompressed SVR4 newc archive produced by build-product-guest.py."""

import re


def entries(data):
    """Yield (relative name, mode, bytes), rejecting malformed or ambiguous archives."""
    offset = 0
    seen = set()
    while True:
        header = data[offset:offset + 110]
        if not re.fullmatch(rb"070701[0-9a-fA-F]{104}", header):
            raise ValueError(f"invalid newc header at offset {offset}")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, size, namesize = fields[1], fields[6], fields[11]
        name_start = offset + len(header)
        name_end = name_start + namesize
        content_start = (name_end + 3) & ~3
        content_end = content_start + size
        offset = (content_end + 3) & ~3
        if namesize < 2 or offset > len(data) or data[name_end - 1] != 0:
            raise ValueError("truncated or invalid newc entry")
        name = data[name_start:name_end - 1].decode()
        if "\0" in name or any(part in {"", ".", ".."} for part in name.split("/")):
            raise ValueError(f"newc entry outside the archive root or non-canonical: {name!r}")
        if name in seen:
            raise ValueError(f"duplicate newc entry: {name}")
        if name == "TRAILER!!!":
            if size or any(data[offset:]):
                raise ValueError("unexpected data at the end of the newc archive")
            return
        seen.add(name)
        yield name, mode, data[content_start:content_end]
