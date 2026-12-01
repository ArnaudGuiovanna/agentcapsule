#!/usr/bin/env python3
"""The release version rule (SDK-06), shared by the release scripts.

A release tag is vMAJOR.MINOR.PATCH, or vMAJOR.MINOR.PATCH-PRE for a
pre-release. The contract the release ships, openapi/openapi.yaml, names
MAJOR.MINOR.PATCH in info.version, without the pre-release suffix;
GET /v1/version answers it as api_version and the release as release.
The TypeScript SDK package is versioned with the tag without its "v".

build-release.py and build-sdk-package.py refuse a tag whose contract names
another version. The contract is read line by line, without a YAML library:
info is a block mapping at the top level and version one of its keys, plain
or quoted; any other form is refused rather than guessed.
"""

import re

TAG_PATTERN = re.compile(r"v(\d+\.\d+\.\d+)(-[0-9A-Za-z.]+)?")
CONTRACT_VERSION = re.compile(r"\d+\.\d+\.\d+")


def _release(tag):
    match = TAG_PATTERN.fullmatch(tag)
    if not match:
        raise ValueError(f"{tag!r} is not a release tag (vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-PRE)")
    return match.group(1)


def package_version(tag):
    """The SDK package version of a release tag: the tag without its "v"."""
    _release(tag)
    return tag[1:]


def _scalar(raw):
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        rest = raw[end + 1:].strip() if end > 0 else "unterminated"
        if end < 0 or (rest and not rest.startswith("#")):
            raise ValueError(f"openapi.yaml: info.version {raw!r} is not a quoted scalar")
        return raw[1:end]
    return raw.split(" #", 1)[0].strip()


def contract_version(text):
    """info.version of an OpenAPI document in YAML."""
    found = []
    in_info = False
    indent = None
    for line in text.splitlines():
        content = line.strip()
        if not content or content.startswith("#"):
            continue
        depth = len(line) - len(line.lstrip(" "))
        if depth == 0:
            if in_info:
                break
            in_info = line.split(" #", 1)[0].rstrip() == "info:"
            continue
        if not in_info:
            continue
        if indent is None:
            indent = depth
        if depth == indent and (content == "version:" or content.startswith("version: ")):
            found.append(content[len("version:"):])
    if len(found) != 1:
        raise ValueError(f"openapi.yaml: expected one info.version in a block mapping, found {len(found)}")
    version = _scalar(found[0])
    if not CONTRACT_VERSION.fullmatch(version):
        raise ValueError(f"openapi.yaml: info.version {version!r} is not MAJOR.MINOR.PATCH")
    return version


def check_contract(tag, text):
    """Refuse a release tag whose contract (the text of openapi.yaml) names another version."""
    release = _release(tag)
    version = contract_version(text)
    if version != release:
        raise ValueError(f"openapi/openapi.yaml info.version is {version}; release {tag} needs {release}. "
                         "Set info.version to the release before tagging (docs/release.md)")
    return version
