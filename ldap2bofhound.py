#!/usr/bin/env python3
"""
ldap2bofhound.py
================

Convert raw `ldapsearch` LDIF output into the flat-text format produced by
pyldapsearch (and consumed by bofhound for BloodHound ingestion).

This script is fully self-contained and requires only the Python 3 standard
library.
"""
from __future__ import annotations

import argparse
import base64
import os
import re
import ssl
import sys
import uuid
from typing import Dict, List, Optional, TextIO, Tuple

# ---------------------------------------------------------------------------
# Constants (mirrors pyldapsearch formatting rules)
# ---------------------------------------------------------------------------

_ENTRY_SEPARATOR = "-" * 20  # exactly what pyldapsearch emits

# Attributes whose values must remain Base64 because they store binary blobs.
# This list is kept in sync with pyldapsearch.Ldapsearch._base64_attributes.
_BASE64_ATTRS_LC = {
    "ntsecuritydescriptor",
    "msds-generationid",
    "auditingpolicy",
    "dsasignature",
    "ms-ds-creatorsid",
    "logonhours",
    "cacertificate",
    "pkiexpirationperiod",
    "pkioverlapperiod",
    "pkikeyusage",
    "authorityrevocationlist",
    "certificaterevocationlist",
    "dnsrecord",
}

# Attributes that must be printed using their raw textual representation.
# This list is kept in sync with pyldapsearch.Ldapsearch._raw_attributes.
_RAW_ATTRS_LC = {
    "whencreated",
    "whenchanged",
    "dscorepropagationdata",
    "accountexpires",
    "badpasswordtime",
    "pwdlastset",
    "lastlogontimestamp",
    "lastlogon",
    "lastlogoff",
    "maxpwdage",
    "minpwdage",
    "creationtime",
    "lockoutobservationwindow",
    "lockoutduration",
}

# Attributes that store GUIDs in little-endian byte order.
# This list is kept in sync with pyldapsearch.Ldapsearch._uuid_attributes.
_UUID_LE_ATTRS_LC = {"objectguid", "schemaidguid"}

# Attributes that must be ignored entirely.
# This list is kept in sync with pyldapsearch.Ldapsearch._ignore_attributes.
_IGNORE_ATTRS_LC = {"usercertificate"}

_SID_ATTRS_LC = {"objectsid", "securityidentifier"}
_RETRIEVED_LINE_RE = re.compile(rb"^Retrieved ([0-9]+) results total$")

# Certain AD CS-related LDAP attributes contain DER-encoded blobs. If these are
# empty or malformed (seen in some ldapsearch dumps), bofhound may crash when it
# tries to parse them. We conservatively drop values that don't look like DER.
_DER_BLOB_ATTRS_LC = {
    "cacertificate",
    "authorityrevocationlist",
    "certificaterevocationlist",
}
_X509_CERT_ATTRS_LC = {"cacertificate"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sid_from_bytes(raw: bytes) -> str:
    """Decode a Windows SID from raw bytes to the canonical S-1-5-... form."""
    rev, sub_count = raw[0], raw[1]
    authority = int.from_bytes(raw[2:8], "big")
    sub_auths = [
        str(int.from_bytes(raw[8 + 4 * i : 12 + 4 * i], "little"))
        for i in range(sub_count)
    ]
    return f"S-{rev}-{authority}-" + "-".join(sub_auths)


def _guid_le_to_str(raw: bytes) -> str:
    """Convert little-endian GUID bytes to the standard dashed string form."""
    return str(uuid.UUID(bytes_le=raw))


def _comma_join(values: List[str]) -> str:
    """Join multivalued LDAP attributes with comma+space."""
    return ", ".join(values)


def _looks_like_der_sequence(raw: bytes) -> bool:
    """
    Very small DER sanity check: validate that `raw` starts with a SEQUENCE and
    that the length encoding is consistent with the available bytes.

    This is intentionally minimal and dependency-free (stdlib only).
    """
    if len(raw) < 2:
        return False

    # SEQUENCE tag
    if raw[0] != 0x30:
        return False

    length_octet = raw[1]

    # Short form length
    if length_octet < 0x80:
        total_len = 2 + length_octet
        return total_len <= len(raw) and total_len >= 4

    # Long form length
    num_len_bytes = length_octet & 0x7F
    if num_len_bytes == 0 or num_len_bytes > 4:
        return False
    if len(raw) < 2 + num_len_bytes:
        return False

    length = int.from_bytes(raw[2 : 2 + num_len_bytes], "big")
    total_len = 2 + num_len_bytes + length
    return total_len <= len(raw) and total_len >= 8


def _is_valid_der_x509_certificate(raw: bytes) -> bool:
    """
    Best-effort validation that `raw` is a DER-encoded X.509 certificate.

    We use `ssl.DER_cert_to_PEM_cert()` (OpenSSL) when available since it will
    reject non-certificate ASN.1 blobs that still pass a generic DER check.
    """
    if not _looks_like_der_sequence(raw):
        return False
    try:
        ssl.DER_cert_to_PEM_cert(raw)
        return True
    except Exception:
        return False


def _filter_invalid_der_b64_values(attr_lc: str, b64_values: List[str]) -> List[str]:
    """
    Drop base64 values that don't decode into plausible DER blobs for attributes
    that bofhound parses as ASN.1.
    """
    if attr_lc not in _DER_BLOB_ATTRS_LC:
        return b64_values

    filtered: List[str] = []
    for b64 in b64_values:
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            continue

        if attr_lc in _X509_CERT_ATTRS_LC:
            if not _is_valid_der_x509_certificate(raw):
                continue
        else:
            if not _looks_like_der_sequence(raw):
                continue

        filtered.append(b64)

    return filtered


# ---------------------------------------------------------------------------
# LDIF parsing
# ---------------------------------------------------------------------------

def _iter_ldif_entries(stream: TextIO):
    """
    Minimal streaming LDIF parser.

    Yields entries as dicts: {attr: [(value, is_base64), ...], ...}
    """
    entry: Optional[Dict[str, List[Tuple[str, bool]]]] = None
    last_attr: Optional[str] = None

    for raw_line in stream:
        line = raw_line.rstrip("\n")

        # Ignore comments and LDIF version header
        if line.startswith("#") or line.lower().startswith("version:"):
            continue

        # Blank line -> end of entry
        if line == "":
            if entry is not None:
                yield entry
            entry, last_attr = None, None
            continue

        # Line continuation (RFC 2849)
        if line.startswith(" ") and entry is not None and last_attr:
            prev_val, is_b64 = entry[last_attr][-1]
            entry[last_attr][-1] = (prev_val + line[1:], is_b64)
            continue

        # Regular "attr: value" line
        if ":" not in line:
            # Malformed - skip silently
            continue

        attr, remainder = line.split(":", 1)
        attr = attr.strip()

        if attr.lower() == "dn":
            # New entry begins
            entry, last_attr = {}, None
            continue

        if entry is None:
            # Attribute appeared before the DN - ignore
            continue

        is_b64 = remainder.startswith(":")
        value = remainder.lstrip(":").lstrip()
        entry.setdefault(attr, []).append((value, is_b64))
        last_attr = attr

    # Append the last entry if the file did not end with a blank line
    if entry is not None:
        yield entry


def _parse_ldif(stream: TextIO) -> List[Dict[str, List[Tuple[str, bool]]]]:
    """
    Minimal LDIF parser: returns a list of entries.

    Each entry is a dict: {attr: [(value, is_base64), ...], ...}
    """
    return list(_iter_ldif_entries(stream))


# ---------------------------------------------------------------------------
# Formatting (match pyldapsearch behavior)
# ---------------------------------------------------------------------------


def _format_attribute(attr: str, values: List[Tuple[str, bool]]) -> Optional[str]:
    """
    Apply type-specific formatting rules to an LDAP attribute and return the
    string to print. Returns None if the attribute must be omitted.
    """
    attr_lc = attr.lower()
    if attr_lc in _IGNORE_ATTRS_LC:
        return None

    # pyldapsearch skips a single attribute if any formatting error occurs.
    try:
        # SID attributes
        if attr_lc in _SID_ATTRS_LC:
            val_str, is_b64 = values[0]
            raw = base64.b64decode(val_str) if is_b64 else val_str.encode("utf-8")
            return _sid_from_bytes(raw)

        # Raw attributes (always use the first value only, even if multi-valued)
        if attr_lc in _RAW_ATTRS_LC:
            val_str, is_b64 = values[0]
            if not is_b64:
                return val_str
            raw = base64.b64decode(val_str)
            return raw.decode("utf-8")

        # Multi-valued attributes
        if len(values) > 1:
            if attr_lc in _BASE64_ATTRS_LC:
                out_vals: List[str] = []
                for val_str, is_b64 in values:
                    if is_b64:
                        out_vals.append(val_str)
                    else:
                        out_vals.append(base64.b64encode(val_str.encode("utf-8")).decode("utf-8"))

                out_vals = _filter_invalid_der_b64_values(attr_lc, out_vals)
                if not out_vals:
                    return None
                return _comma_join(out_vals)

            # Non-base64 multivalued: join decoded UTF-8 strings. If any value
            # cannot be decoded, pyldapsearch raises and the attribute is omitted.
            out_vals = []
            for val_str, is_b64 in values:
                if not is_b64:
                    out_vals.append(val_str)
                    continue
                raw = base64.b64decode(val_str)
                out_vals.append(raw.decode("utf-8"))
            return _comma_join(out_vals)

        # Single-valued attributes
        val_str, is_b64 = values[0]

        if attr_lc in _BASE64_ATTRS_LC:
            if is_b64:
                out_val = val_str
            else:
                out_val = base64.b64encode(val_str.encode("utf-8")).decode("utf-8")

            out_vals = _filter_invalid_der_b64_values(attr_lc, [out_val])
            return out_vals[0] if out_vals else None

        if attr_lc in _UUID_LE_ATTRS_LC:
            if not is_b64:
                return val_str
            raw = base64.b64decode(val_str)
            return _guid_le_to_str(raw)

        if not is_b64:
            return val_str

        # Default: attempt to decode bytes as UTF-8. If it fails, omit the
        # attribute (pyldapsearch behavior).
        raw = base64.b64decode(val_str)
        return raw.decode("utf-8")
    except Exception:
        return None


def _format_entry(entry: Dict[str, List[Tuple[str, bool]]]) -> List[str]:
    """Return all printable lines for a single LDAP entry."""
    lines = [_ENTRY_SEPARATOR]
    # Preserve LDIF attribute order (dict insertion order).
    for attr, vals in entry.items():
        formatted = _format_attribute(attr, vals)
        if formatted is not None:
            lines.append(f"{attr}: {formatted}")
    return lines


# ---------------------------------------------------------------------------
# Output handling
# ---------------------------------------------------------------------------


def _first_nonempty_line_bytes(path: str, max_bytes: int = 8192) -> bytes:
    with open(path, "rb") as f:
        chunk = f.read(max_bytes)
    for line in chunk.splitlines():
        if line.strip():
            return line
    return b""


def _last_nonempty_line_bytes(path: str, max_bytes: int = 8192) -> bytes:
    size = os.path.getsize(path)
    if size == 0:
        return b""
    with open(path, "rb") as f:
        f.seek(max(0, size - max_bytes), os.SEEK_SET)
        chunk = f.read()
    for line in reversed(chunk.splitlines()):
        if line.strip():
            return line
    return b""


def _is_pyldapsearch_flat_text_file(path: str) -> bool:
    """
    Best-effort validation that an existing output file looks like pyldapsearch
    flat-text output. This prevents accidentally appending to a raw LDIF dump.
    """
    try:
        if os.path.getsize(path) == 0:
            return True
    except OSError:
        return False

    first = _first_nonempty_line_bytes(path)
    if first != _ENTRY_SEPARATOR.encode("ascii"):
        return False

    last = _last_nonempty_line_bytes(path)
    return _RETRIEVED_LINE_RE.match(last) is not None


def _ensure_output_ready_for_append(ostream: TextIO, output_path: str) -> None:
    try:
        if os.path.getsize(output_path) == 0:
            return
    except OSError:
        return

    # If the file does not end in a newline, add one before appending.
    with open(output_path, "rb") as f:
        f.seek(-1, os.SEEK_END)
        last = f.read(1)
    if last not in (b"\n", b"\r"):
        ostream.write("\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert ldapsearch LDIF to pyldapsearch/bofhound flat-text format.",
        epilog=(
            "If no input file is supplied, stdin is read. "
            "If no output file is supplied, output is written to stdout."
        ),
    )
    parser.add_argument(
        "-i", "--input", metavar="FILE",
        help="LDIF input file (defaults to stdin)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="Output file (defaults to stdout)",
    )
    args = parser.parse_args()

    istream = open(args.input, encoding="utf-8", errors="ignore") if args.input else sys.stdin
    ostream: Optional[TextIO] = None
    try:
        if args.output:
            if os.path.exists(args.output) and not _is_pyldapsearch_flat_text_file(args.output):
                print(
                    f"Error: output file already exists but does not look like pyldapsearch flat-text output: {args.output}",
                    file=sys.stderr,
                )
                print(
                    "Refusing to append to avoid corrupting an unrelated file (e.g. a raw LDIF dump).",
                    file=sys.stderr,
                )
                raise SystemExit(1)

            ostream = open(args.output, "a", encoding="utf-8", newline="\n")
            _ensure_output_ready_for_append(ostream, args.output)
        else:
            ostream = sys.stdout

        counter = 0
        for entry in _iter_ldif_entries(istream):
            ostream.write("\n".join(_format_entry(entry)) + "\n")
            counter += 1
        ostream.write(f"Retrieved {counter} results total\n")
    finally:
        if args.input:
            istream.close()
        if args.output and ostream is not None:
            ostream.close()


if __name__ == "__main__":
    main()
