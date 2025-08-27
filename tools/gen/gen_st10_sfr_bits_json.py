#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_st10_sfr_bits.py — run from {repo}/tools/gen
Parses SFR XML (with or without namespaces) and emits a compact JSON:
  {repo}/src/main/resources/st10/st10_sfr_bits.json

Usage:
  # default search order for XML: as given, then data/languages, then tools/gen/inputs
  python3 tools/gen/gen_st10_sfr_bits.py                # tries regst10f275e.xml by default
  python3 tools/gen/gen_st10_sfr_bits.py regst10f275e.xml
  python3 tools/gen/gen_st10_sfr_bits.py /path/to/your.xml
"""

from __future__ import annotations
import sys, json
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import OrderedDict, defaultdict
from typing import Dict, Iterable, Tuple, List

# -------- namespace-agnostic helpers --------

def localname(tag: str) -> str:
    """Return the local tag name without the namespace."""
    if tag and tag[0] == "{":
        return tag.split("}", 1)[1]
    return tag

def iter_by_local(elem: ET.Element, name: str) -> Iterable[ET.Element]:
    """Iterate all descendants (including self) whose local tag name matches."""
    for e in elem.iter():
        if localname(e.tag) == name:
            yield e

def children_by_local(elem: ET.Element, name: str) -> List[ET.Element]:
    """Return direct children whose local tag name matches."""
    return [c for c in list(elem) if localname(c.tag) == name]

def text_or(el: ET.Element, attr: str, default: str = "") -> str:
    v = el.get(attr)
    return v if v is not None else default

# -------- value and key helpers --------

def parse_values(bit_el: ET.Element) -> "OrderedDict[str,str]":
    vals: "OrderedDict[str,str]" = OrderedDict()
    for v in children_by_local(bit_el, "value"):
        val = text_or(v, "value").strip()
        desc = text_or(v, "description").strip()
        if val != "":
            vals[val] = desc
    return vals

def field_key(start_s: str, end_s: str) -> Tuple[object, object]:
    try:
        s = int(start_s, 10)
        e = int(end_s, 10)
        return (s, e)
    except Exception:
        return (start_s, end_s)

# -------- core merge logic --------

def merge_fields(base: dict, extra: dict):
    """
    Merge dicts keyed by (start,end). Prefer 'extra' name; keep base name as alias if different.
    Also carry over desc/access/values if missing in 'extra'.
    """
    out = {k: dict(v) for k, v in base.items()}
    for k, v in extra.items():
        if k in out:
            old = out[k]
            # merge names/aliases
            if v.get("name") and old.get("name") and v["name"] != old["name"]:
                v_aliases = list(v.get("aliases") or [])
                v_aliases.append(old["name"])
                v_aliases.extend([a for a in (old.get("aliases") or []) if a])
                seen = OrderedDict((a, 1) for a in v_aliases if a)
                v["aliases"] = list(seen.keys())
            # carry missing meta
            for fld in ("desc", "access", "values"):
                if not v.get(fld) and old.get(fld):
                    v[fld] = old[fld]
        out[k] = v
    return out

# -------- XML extraction (namespace-agnostic) --------

def load_types(root: ET.Element) -> Dict[str, dict]:
    """Collect reusable <sfrtype> field definitions."""
    types: Dict[str, dict] = {}
    for st in iter_by_local(root, "sfrtype"):
        tname = text_or(st, "name")
        if not tname:
            continue
        fields = {}
        for bf in children_by_local(st, "bitfield"):
            start, end = text_or(bf, "start"), text_or(bf, "end")
            name = text_or(bf, "name").strip()
            access = text_or(bf, "access").strip()
            desc = text_or(bf, "description").strip()
            aliases = [text_or(a, "name").strip() for a in children_by_local(bf, "alias")]
            values = parse_values(bf)
            fields[field_key(start, end)] = {
                "name": name, "start": start, "end": end,
                "access": access, "desc": desc,
                "aliases": [a for a in aliases if a],
                "values": values
            }
        types[tname] = fields
    return types

def extract(xml_path: Path):
    tree = ET.parse(str(xml_path))
    root = tree.getroot()
    types = load_types(root)

    sfr_map = OrderedDict()
    structs = OrderedDict()

    for sfr in iter_by_local(root, "sfr"):
        name = text_or(sfr, "name").strip()
        addr = text_or(sfr, "address").strip()
        if not name or not addr:
            continue

        desc = text_or(sfr, "description").strip()
        default = text_or(sfr, "default").strip()
        sfr_map[name] = addr

        merged = {}
        tname = sfr.get("sfrtype")
        if tname and tname in types:
            merged = merge_fields(merged, types[tname])

        local = {}
        for bf in children_by_local(sfr, "bitfield"):
            start, end = text_or(bf, "start"), text_or(bf, "end")
            bf_name = text_or(bf, "name").strip()
            access = text_or(bf, "access").strip()
            bdesc = text_or(bf, "description").strip()
            aliases = [text_or(a, "name").strip() for a in children_by_local(bf, "alias")]
            values = parse_values(bf)
            local[field_key(start, end)] = {
                "name": bf_name, "start": start, "end": end,
                "access": access, "desc": bdesc,
                "aliases": [a for a in aliases if a],
                "values": values
            }
        merged = merge_fields(merged, local)

        # collect sfr-level aliases (alias oldBitName -> newAlias)
        alias_for = defaultdict(list)
        for al in children_by_local(sfr, "alias"):
            a_name = text_or(al, "name").strip()
            base = text_or(al, "definition").strip()
            if a_name and base:
                alias_for[base].append(a_name)

        # stable ordering by numeric bit range where possible
        items = list(merged.items())

        def ksort(k):
            try:
                s, e = k
                return (int(s), int(e))
            except Exception:
                return k

        items.sort(key=lambda kv: ksort(kv[0]))

        fields = []
        for (_k, f) in items:
            if not f.get("name"):
                continue
            base_name = f["name"]
            extra_aliases = alias_for.get(base_name, [])
            if extra_aliases:
                al = list(f.get("aliases") or [])
                al.extend(extra_aliases)
                seen = OrderedDict((a, 1) for a in al if a)
                f["aliases"] = list(seen.keys())

            fld = {
                "name": str(f["name"]),
                "start": str(f["start"]),
                "end": str(f["end"]),
            }
            if f.get("access"): fld["access"] = str(f["access"])
            if f.get("desc"):   fld["desc"]   = str(f["desc"])
            if f.get("aliases"):
                fld["aliases"] = [str(a) for a in f["aliases"] if a]
            if f.get("values"):
                fld["values"] = {str(k): str(v) for k, v in f["values"].items()}
            fields.append(fld)

        if fields:
            structs[name] = {
                "width": "16",
                "desc": desc,
                "default": default,
                "fields": fields
            }

    out = OrderedDict()
    out["meta"] = {
        "source": str(xml_path),
        "schema": "st10_sfr_bits.v1",
        "note": "All numbers are strings for tiny JSON parser compatibility."
    }
    out["sfr"] = sfr_map
    out["structs"] = structs
    return out

# -------- repo layout & I/O --------

def find_repo_dirs() -> Tuple[Path, Path, Path, Path]:
    """
    Returns (repo_root, languages_dir, gen_inputs_dir, resources_dir)
    based on this script path: <repo>/tools/gen/gen_st10_sfr_bits.py
    """
    script_path = Path(__file__).resolve()
    repo_root = script_path.parents[2]  # .../tools/gen/ -> parents[2] is repo
    languages_dir = repo_root / "data" / "languages"
    inputs_dir = repo_root / "tools" / "gen" / "inputs"
    resources_dir = repo_root / "src" / "main" / "resources" / "st10"
    return repo_root, languages_dir, inputs_dir, resources_dir

def resolve_xml_path(arg_path: str | None, languages_dir: Path, inputs_dir: Path) -> Path:
    candidates: List[Path] = []
    if arg_path:
        p = Path(arg_path)
        candidates.append(p if p.is_absolute() else Path.cwd() / p)
    else:
        candidates.append(Path.cwd() / "regst10f275e.xml")

    # also try repo defaults if not found
    for suffix in (arg_path, "regst10f275e.xml"):
        if not suffix:
            continue
        candidates.append(languages_dir / suffix)
        candidates.append(inputs_dir / suffix)

    for c in candidates:
        if c and c.exists():
            return c.resolve()

    msg = "[ERROR] XML not found. Looked in:\n" + "\n".join(f"  - {c}" for c in candidates if c)
    print(msg, file=sys.stderr)
    sys.exit(2)

def main():
    # derive repo layout from this script location
    repo_root, languages_dir, inputs_dir, resources_dir = find_repo_dirs()

    # input
    arg_path = sys.argv[1] if len(sys.argv) >= 2 else None
    xml_path = resolve_xml_path(arg_path, languages_dir, inputs_dir)

    # output
    resources_dir.mkdir(parents=True, exist_ok=True)
    out_path = resources_dir / "st10_sfr_bits.json"

    data = extract(xml_path)
    out_text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    out_path.write_text(out_text, encoding="utf-8")

    print(f"[OK] Wrote {out_path} ({len(out_text)} bytes)")

if __name__ == "__main__":
    main()
