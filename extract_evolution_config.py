#!/usr/bin/env python3
"""Extract the Evolution RAT .cfg record from a PE file (static, offline)."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path


CFG_START = b"##CFG_START##"
CFG_END = b"##CFG_END####"
RECORD_SIZE = 0xA0
HOST_OFFSET = 0x10
HOST_SIZE = 0x80
PORT_OFFSET = 0x90
STARTUP_FLAG_OFFSET = 0x92
END_OFFSET = 0x93


class ExtractionError(Exception):
    """Raised when the input does not contain a valid expected config record."""


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def pe_sections(data: bytes) -> tuple[list[tuple[str, int, int]], str]:
    """Return PE sections and whether the COFF image is an EXE-style image or DLL."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ExtractionError("Input does not have a valid DOS MZ header.")

    pe_offset = u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ExtractionError("PE signature is missing or outside the file.")

    section_count = u16(data, pe_offset + 6)
    characteristics = u16(data, pe_offset + 22)
    optional_size = u16(data, pe_offset + 20)
    optional_offset = pe_offset + 24
    section_table = optional_offset + optional_size
    if optional_offset + optional_size > len(data):
        raise ExtractionError("Optional header extends beyond the file.")
    if section_table + section_count * 40 > len(data):
        raise ExtractionError("Section table extends beyond the file.")

    magic = u16(data, optional_offset)
    if magic not in (0x10B, 0x20B):
        raise ExtractionError(f"Unsupported PE optional-header magic: 0x{magic:04x}.")

    sections = []
    for index in range(section_count):
        entry = section_table + index * 40
        name = data[entry : entry + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        raw_size = u32(data, entry + 16)
        raw_offset = u32(data, entry + 20)
        if raw_offset + raw_size > len(data):
            raise ExtractionError(f"Section {name!r} extends beyond the input file.")
        sections.append((name, raw_offset, raw_size))
    pe_type = "DLL" if characteristics & 0x2000 else "PE executable"
    return sections, pe_type


def extract_config(path: Path) -> dict[str, object]:
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    sections, pe_type = pe_sections(data)
    cfg_sections = [s for s in sections if s[0] == ".cfg"]
    if not cfg_sections:
        raise ExtractionError("No PE section named .cfg was found.")

    records: list[dict[str, object]] = []
    for _, section_offset, section_size in cfg_sections:
        section = data[section_offset : section_offset + section_size]
        cursor = 0
        while True:
            start = section.find(CFG_START, cursor)
            if start < 0:
                break
            cursor = start + 1
            if start + END_OFFSET + len(CFG_END) > len(section):
                continue
            if section[start + END_OFFSET : start + END_OFFSET + len(CFG_END)] != CFG_END:
                continue

            record = section[start : start + RECORD_SIZE]
            if len(record) < RECORD_SIZE:
                continue
            raw_host = record[HOST_OFFSET : HOST_OFFSET + HOST_SIZE]
            host_bytes = raw_host.split(b"\0", 1)[0]
            try:
                host = host_bytes.decode("ascii")
            except UnicodeDecodeError:
                continue

            port = struct.unpack_from("<H", record, PORT_OFFSET)[0]
            startup_flag = record[STARTUP_FLAG_OFFSET]
            if not host or not 1 <= port <= 65535 or startup_flag not in (0, 1):
                continue
            records.append(
                {
                    "section": ".cfg",
                    "pe_type": pe_type,
                    "sha256": sha256,
                    "record_file_offset": section_offset + start,
                    "record_rva": start,
                    "host": host,
                    "port": port,
                    "transport": "TCP",
                    "startup_copy_enabled": bool(startup_flag),
                    "startup_flag_raw": startup_flag,
                    "host_field_offset": HOST_OFFSET,
                    "port_field_offset": PORT_OFFSET,
                    "startup_flag_offset": STARTUP_FLAG_OFFSET,
                    "port_bytes_le": record[PORT_OFFSET : PORT_OFFSET + 2].hex(" ").upper(),
                }
            )

    if not records:
        raise ExtractionError("No valid CFG marker pair and record layout found in .cfg.")
    if len(records) != 1:
        raise ExtractionError(f"Found {len(records)} valid config records; refusing to choose one.")
    result = records[0]
    result["input_file"] = str(path.resolve())
    result["section_file_offset"] = cfg_sections[0][1]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract Evolution RAT configuration from one PE or a folder of PE files."
    )
    parser.add_argument("input_path", type=Path, help="PE file or folder containing PE files.")
    parser.add_argument(
        "--recursive", action="store_true",
        help="When input_path is a folder, search its subfolders too.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--defang", action="store_true", help="Defang dots in the reported host.")
    parser.add_argument(
        "-o", "--output", type=Path,
        help="Write the complete results to this file (format follows --json).",
    )
    args = parser.parse_args()

    input_path = args.input_path
    if not input_path.exists():
        print(f"error: input path does not exist: {input_path}", file=sys.stderr)
        return 1

    if input_path.is_file():
        files = [input_path]
    elif input_path.is_dir():
        iterator = input_path.rglob("*") if args.recursive else input_path.glob("*")
        files = sorted(p for p in iterator if p.is_file())
        if not files:
            print(f"error: no candidate PE files found in {input_path}", file=sys.stderr)
            return 1
    else:
        print(f"error: input path is neither a file nor a folder: {input_path}", file=sys.stderr)
        return 1

    results: list[dict[str, object]] = []
    failures = 0
    for file_path in files:
        try:
            result = extract_config(file_path)
            if args.defang:
                result["host"] = str(result["host"]).replace(".", "[.]")
            result["status"] = "matched"
            results.append(result)
        except (OSError, ExtractionError, struct.error) as exc:
            failures += 1
            try:
                digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            except OSError:
                digest = None
            results.append({
                "input_file": str(file_path.resolve()),
                "sha256": digest,
                "status": "no_match",
                "error": str(exc),
            })

    if args.json:
        output_text = json.dumps(results, indent=2)
    else:
        output_lines = []
        for index, result in enumerate(results):
            if index:
                output_lines.append("")
            output_lines.append(f"[{result['status']}] {result['input_file']}")
            if result.get("sha256"):
                output_lines.append(f"  SHA-256:                   {result['sha256']}")
            if result["status"] == "matched":
                output_lines.append(f"  PE type:                   {result['pe_type']}")
            if result["status"] == "matched":
                output_lines.append(f"  Config record offset:      0x{result['record_file_offset']:X}")
                output_lines.append(f"  C2 host:                   {result['host']}")
                output_lines.append(f"  C2 port:                   {result['port']} ({result['transport']})")
                output_lines.append(f"  Port bytes (little-endian): {result['port_bytes_le']}")
                output_lines.append(f"  Startup copy enabled:      {result['startup_copy_enabled']} (raw={result['startup_flag_raw']})")
            else:
                output_lines.append(f"  {result['error']}")
        output_lines.append("")
        output_lines.append(f"Scanned {len(files)} file(s): {len(files) - failures} matched, {failures} without a valid config.")
        output_text = "\n".join(output_lines)

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output_text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write output file: {exc}", file=sys.stderr)
            return 1
        print(f"Results written to {args.output}")
    else:
        print(output_text)
    return 1 if failures == len(files) else 0


if __name__ == "__main__":
    raise SystemExit(main())
