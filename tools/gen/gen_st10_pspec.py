#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_st10_pspec.py — emit a pspec with aligned <symbol/> attributes,
and verify that all symbols are covered by the static <default_memory_blocks>
present in the PSPEC_TEMPLATE below.

Usage (from repo root OR anywhere):
  python3 tools/gen/gen_st10_pspec.py regst10f275e.xml --outfile st10f275.pspec --with-desc --strict

Notes:
- By default, relative --outfile goes to <repo>/data/languages/.
- You can override destination with --outdir (absolute or relative).
- Input XML paths are resolved in this order:
    1) as-given (CWD)
    2) <repo>/data/languages/<path>
    3) <repo>/tools/gen/inputs/<path>
"""

from __future__ import annotations
import argparse, sys, os, re, xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Iterable, Tuple, Dict
from pathlib import Path

PSPEC_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>

<!-- See Relax specification: Ghidra/Framework/SoftwareModeling/data/languages/processor_spec.rxg -->

<processor_spec>

    <properties>
        <property key="addressesDoNotAppearDirectlyInCode" value="true"/>
        <property key="pcodeInjectLibraryClass" value="ghidrainfineon.PcodeInject"/>
    </properties>

    <programcounter register="IP"/>
    <data_space space="ram"/>

    <register_data>
        <register name="contextreg" hidden="true"/>
        <register name="Counter" hidden="true"/>
        <register name="ExtrEn" hidden="true"/>
        <register name="ExtpEn" hidden="true"/>
        <register name="ExtsEn" hidden="true"/>
        <register name="Extp" hidden="true"/>
        <register name="Exts" hidden="true"/>
    </register_data>

    <default_symbols>
        <symbol name="RESET_VECTOR" address="ram:10000" entry="true" type="code"/>
{DEFAULT_SYMBOLS}
    </default_symbols>

    <default_memory_blocks>
        <memory_block name="XRAM1"      start_address="ram:0xE000"  length="0x0800"  mode="rwv" initialized="false"/>
        <memory_block name="XSSC"       start_address="ram:0xE800"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="XASC"       start_address="ram:0xE900"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="XI2C"       start_address="ram:0xEA00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="XMISC"      start_address="ram:0xEB00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="XPWM"       start_address="ram:0xEC00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="XRTC"       start_address="ram:0xED00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="CAN2"       start_address="ram:0xEE00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="CAN1"       start_address="ram:0xEF00"  length="0x0100"  mode="rwv" initialized="false"/>
        <memory_block name="ESFR"       start_address="ram:0xF000"  length="0x0200"  mode="rwv" initialized="false"/>
        <memory_block name="IRAM"       start_address="ram:0xF600"  length="0x0800"  mode="rwv" initialized="false"/>
        <memory_block name="SFR"        start_address="ram:0xFE00"  length="0x0200"  mode="rwv" initialized="false"/>
        <!-- Nice place for binary there? ram:0x10000 len 0xC0000 for st10f275 end=ram:0xD0000 -->
        <!-- Flash register interface: FCRx/FDRx/FAR/FER -->
        <memory_block name="FLASH_IF"   start_address="ram:0xE0000" length="0x0020" mode="rwv" initialized="false"/>
        <memory_block name="FLASH_NVR"  start_address="ram:0xEDFB0" length="0x0010" mode="rwv" initialized="false"/>
        <memory_block name="XFICR"      start_address="ram:0xEE000" length="0x0100"  mode="rwv" initialized="false"/>
        <!-- when when XPERCON.XRAM2EN=1 then -->
        <!-- or just a huge region <memory_block name="FLASH" start_address="ram:0xE0000" length="0x10000" mode="rwv" initialized="false"/> -->
        <memory_block name="XRAM2"      start_address="ram:0xF0000" length="0x10000" mode="rwv" initialized="false"/>
    </default_memory_blocks>

</processor_spec>
"""

# ---------- helpers for SFR XML ----------
def detect_namespace(root_tag: str) -> Tuple[Optional[str], str]:
    if root_tag.startswith("{") and "}" in root_tag:
        ns_uri, local = root_tag[1:].split("}", 1)
        return ns_uri, local
    return None, root_tag

def ns_join(ns: Optional[str], local: str) -> str:
    return f"{{{ns}}}{local}" if ns else local

@dataclass
class Sfr:
    name: str
    addr: int
    desc: str = ""
    size: int = 2  # ST10 SFRs are word-addressed; default to 2 bytes

@dataclass
class GroupInfo:
    name: str
    desc: str = ""
    sfrs: List[Sfr] = field(default_factory=list)
    start: int = 0
    end: int = 0

# ---------- arg parsing & repo layout ----------
def parse_args(argv: Iterable[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate a pspec SFR XML (symbols only) and verify coverage against static memory blocks in the template.")
    p.add_argument("xml", nargs="+", help="Input SFR XML file(s)")
    p.add_argument("--outfile", default="st10f275.pspec", help="Output pspec filename (relative paths go to data/languages/ unless --outdir is set)")
    p.add_argument("--outdir", default=None, help="Output directory. If relative, resolved against current working directory.")
    p.add_argument("--space", default="ram", help="Ghidra address space to use (default: ram)")
    p.add_argument("--with-desc", action="store_true", help="Emit description=\"...\" on symbols when present")
    p.add_argument("--exclude-gpr", action="store_true", default=True, help="Exclude GPR/GPRL/GPRH groups (default)")
    p.add_argument("--include-gpr", dest="exclude_gpr", action="store_false", help="Include GPR* groups")
    p.add_argument("--strict", action="store_true", help="Exit with non-zero status if any symbol is outside all memory blocks")
    p.add_argument("--force", action="store_true", help="Bypass repo-layout checks")
    return p.parse_args(argv)

def find_repo_dirs(force: bool=False) -> Tuple[Path, Path, Path]:
    """
    Returns (repo_root, languages_dir, gen_inputs_dir) based on this script path.
    Exits with error if not found unless --force.
    """
    script_path = Path(__file__).resolve()
    # Expected: <repo>/tools/gen/gen_st10_pspec.py
    try:
        repo_root = script_path.parents[2]
    except IndexError:
        repo_root = script_path.parent.parent  # best-effort

    languages_dir = repo_root / "data" / "languages"
    inputs_dir = repo_root / "tools" / "gen" / "inputs"

    missing = []
    if not languages_dir.is_dir():
        missing.append(str(languages_dir))
    if not (repo_root / "tools" / "gen").is_dir():
        missing.append(str(repo_root / "tools" / "gen"))

    if missing and not force:
        sys.stderr.write("[ERROR] Could not locate expected repo layout:\n")
        for m in missing:
            sys.stderr.write(f"  - missing: {m}\n")
        sys.stderr.write("Run with --force to bypass, or ensure you are running from a repository with data/languages and tools/gen.\n")
        sys.exit(2)

    return repo_root, languages_dir, inputs_dir

def resolve_inputs(xml_args: List[str], languages_dir: Path, inputs_dir: Path) -> List[Path]:
    resolved: List[Path] = []
    for arg in xml_args:
        p = Path(arg)
        if p.is_file():
            resolved.append(p.resolve())
            continue
        # try under data/languages/
        cand = (languages_dir / arg)
        if cand.is_file():
            resolved.append(cand.resolve())
            continue
        # try under tools/gen/inputs/
        cand = (inputs_dir / arg)
        if cand.is_file():
            resolved.append(cand.resolve())
            continue
        sys.stderr.write(f"[ERROR] Input XML not found: {arg}\n"
                         f"  looked in: {Path(arg).resolve()}\n"
                         f"             {languages_dir / arg}\n"
                         f"             {inputs_dir / arg}\n")
        sys.exit(2)
    return resolved

def resolve_outpath(outfile: str, outdir_opt: Optional[str], languages_dir: Path) -> Path:
    outpath = Path(outfile)
    if outpath.is_absolute():
        return outpath
    if outdir_opt:
        base = Path(outdir_opt)
        return (base / outpath).resolve()
    # default: drop into data/languages/
    return (languages_dir / outpath).resolve()

# ---------- parse SFR XML ----------
def parse_sfr_xml(path: Path) -> List[GroupInfo]:
    try:
        tree = ET.parse(str(path))
    except ET.ParseError as e:
        sys.stderr.write(f"[ERROR] Failed to parse XML '{path}': {e}\n")
        return []
    root = tree.getroot()
    ns_uri, _ = detect_namespace(root.tag)
    group_tag = ns_join(ns_uri, "group")
    sfr_tag   = ns_join(ns_uri, "sfr")

    infos: List[GroupInfo] = []
    for g in root.findall(group_tag):
        gname = (g.get("name") or "").strip()
        gdesc = (g.get("description") or "").strip()

        sfrs: List[Sfr] = []
        for s in g.findall(sfr_tag):
            nm = s.get("name")
            ad = s.get("address")
            if not nm or not ad:
                continue
            try:
                addr = int(ad, 16)
            except ValueError:
                continue
            desc = (s.get("description") or "").strip()
            size = infer_sfr_size(s)
            sfrs.append(Sfr(nm.strip(), addr, desc, size))

        if not sfrs:
            continue

        sfrs.sort(key=lambda x: x.addr)
        start = sfrs[0].addr
        end   = sfrs[-1].addr + sfrs[-1].size

        infos.append(GroupInfo(gname or "UNNAMED", gdesc, sfrs, start, end))

    return infos

def infer_sfr_size(sfr_elem: ET.Element) -> int:
    return 2

# ---------- symbol formatting ----------
def fmt_hex(v: int) -> str:
    return f"0x{v:X}"

def sanitize_comment_text(s: str) -> str:
    if s is None:
        return ""
    s = s.replace("--", "—")
    if s.endswith("-"):
        s += " "
    return s

def xml_attr(val: str) -> str:
    if val is None:
        return ""
    return (val.replace("&", "&amp;")
               .replace("<", "&lt;")
               .replace('"', "&quot;"))

def make_symbols_text(groups: List[GroupInfo], space: str, with_desc: bool, exclude_gpr: bool) -> str:
    """Align attributes across ALL groups."""
    grouped: List[Tuple[GroupInfo, List[Tuple[str,str,str,Optional[str]]]]] = []
    all_rows: List[Tuple[str,str,str,Optional[str]]] = []

    sel_groups = [g for g in sorted(groups, key=lambda g: g.start)
                  if not (exclude_gpr and g.name in {"GPR", "GPRL", "GPRH"})]

    for gi in sel_groups:
        rows = []
        for s in gi.sfrs:
            seg1 = f'name="{xml_attr(s.name)}"'
            seg2 = f'address="{space}:{fmt_hex(s.addr)}"'
            seg3 = f'size="{s.size}"'
            seg4 = f'description="{xml_attr(s.desc)}"' if (with_desc and s.desc) else None
            row = (seg1, seg2, seg3, seg4)
            rows.append(row)
            all_rows.append(row)
        grouped.append((gi, rows))

    w1 = max((len(r[0]) for r in all_rows), default=0)
    w2 = max((len(r[1]) for r in all_rows), default=0)
    w3 = max((len(r[2]) for r in all_rows), default=0)

    out_lines: List[str] = []
    for gi, rows in grouped:
        out_lines.append(f"    <!-- {sanitize_comment_text(gi.name)} — {sanitize_comment_text(gi.desc)} -->")
        for seg1, seg2, seg3, seg4 in rows:
            line = "        <symbol "
            line += seg1.ljust(w1)
            line += "  " + seg2.ljust(w2)
            line += "  " + seg3.ljust(w3)
            if seg4:
                line += "  " + seg4
            line += "/>"
            out_lines.append(line)
        out_lines.append("")
    return "\n".join(out_lines).rstrip()

# ---------- coverage check against static blocks in the template ----------
# Match ANY address space prefix (ram:, x:, etc.) to be robust
_BLOCK_RE = re.compile(
    r'<memory_block\b[^>]*start_address="[^:"]+:0x([0-9A-Fa-f]+)"[^>]*\blength="0x([0-9A-Fa-f]+)"',
    re.IGNORECASE
)

def parse_template_blocks(pspec_template: str) -> List[Tuple[int,int]]:
    """Return list of (start, end_exclusive) ranges parsed from the template."""
    ranges: List[Tuple[int,int]] = []
    for m in _BLOCK_RE.finditer(pspec_template):
        start = int(m.group(1), 16)
        length = int(m.group(2), 16)
        ranges.append((start, start + length))
    return ranges

def check_symbol_coverage(groups: List[GroupInfo],
                          ranges: List[Tuple[int,int]],
                          exclude_gpr: bool) -> Dict[str, List[Tuple[str,int]]]:
    """
    Returns mapping group_name -> list of (sfr_name, addr) that are NOT covered.
    """
    sel_groups = [g for g in groups if not (exclude_gpr and g.name in {"GPR", "GPRL", "GPRH"})]
    missing: Dict[str, List[Tuple[str,int]]] = {}
    for gi in sel_groups:
        for s in gi.sfrs:
            a = s.addr
            covered = any(start <= a < end for (start,end) in ranges)
            if not covered:
                missing.setdefault(gi.name, []).append((s.name, a))
    return missing

# ---------- write pspec ----------
def write_pspec(outpath: Path, symbols_text: str) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    body = PSPEC_TEMPLATE.replace("{DEFAULT_SYMBOLS}", symbols_text)
    print(f"Writing {outpath}...")
    with open(outpath, "w", encoding="utf-8") as f:
        f.write(body)

# ---------- main ----------
def main(argv: Iterable[str]) -> int:
    args = parse_args(argv)
    repo_root, languages_dir, inputs_dir = find_repo_dirs(args.force)

    # Resolve inputs with fallbacks
    xml_paths = resolve_inputs(args.xml, languages_dir, inputs_dir)

    all_infos: List[GroupInfo] = []
    for x in xml_paths:
        infos = parse_sfr_xml(x)
        if not infos:
            sys.stderr.write(f"[WARN] No groups found in {x}\n")
        all_infos.extend(infos)

    if not all_infos:
        sys.stderr.write("[ERROR] No SFR groups found; nothing to write.\n")
        return 1

    # Generate symbols text
    symbols_text = make_symbols_text(all_infos, args.space, args.with_desc, args.exclude_gpr)

    # Verify coverage against static blocks from the template
    ranges = parse_template_blocks(PSPEC_TEMPLATE)
    missing = check_symbol_coverage(all_infos, ranges, args.exclude_gpr)

    if missing:
        total_missing = sum(len(v) for v in missing.values())
        sys.stderr.write(f"[WARN] {total_missing} symbol(s) are outside all memory blocks.\n")
        # Show a small sample per group
        for gname, lst in sorted(missing.items(), key=lambda kv: kv[0]):
            sample = ", ".join(f"{n}@{fmt_hex(a)}" for n,a in lst[:8])
            more = "" if len(lst) <= 8 else f" …(+{len(lst)-8} more)"
            sys.stderr.write(f"  - {gname}: {sample}{more}\n")
        if args.strict:
            sys.stderr.write("[ERROR] Failing due to --strict.\n")
            return 2
    else:
        print("[OK] All symbols fall within the static memory blocks.")

    # Resolve output path
    outpath = resolve_outpath(args.outfile, args.outdir, languages_dir)

    # Write pspec
    write_pspec(outpath, symbols_text)
    print(f"[OK] Wrote {outpath} with {symbols_text.count('<symbol ')} symbols.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
