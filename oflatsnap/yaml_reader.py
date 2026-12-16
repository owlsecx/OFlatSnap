from __future__ import annotations

from typing import Any, Dict, List, Tuple
import json
import re

# ═══════════════════════════════════════════════════════════════
# MINIMAL YAML READER (snap.yaml subset)
# ═══════════════════════════════════════════════════════════════


def _yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return ""
    if (v[0] == v[-1]) and v[0] in ("'", '"') and len(v) >= 2:
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(x) for x in _split_flow(inner)]
    if v.startswith("{") and v.endswith("}"):
        d: Dict[str, Any] = {}
        for part in _split_flow(v[1:-1]):
            if ":" in part:
                k, val = part.split(":", 1)
                d[k.strip().strip("'\"")] = _yaml_scalar(val)
        return d
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    return v

def _split_flow(s: str) -> List[str]:
    """Split a flow sequence/mapping body on top-level commas."""
    out: List[str] = []
    depth = 0
    buf = ""
    quote = ""
    for ch in s:
        if quote:
            buf += ch
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            buf += ch
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(buf.strip())
            buf = ""
            continue
        buf += ch
    if buf.strip():
        out.append(buf.strip())
    return out

def _strip_comment(line: str) -> str:
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()

def parse_yaml(text: str) -> Any:
    """Parse the block-style YAML subset used by snap.yaml.

    Supports nested mappings, block sequences, flow collections, quoted
    scalars, comments and '|' / '>' block scalars (kept as text). Anchors,
    tags and multi-document streams are not needed for snap.yaml.
    """
    lines: List[Tuple[int, str]] = []
    raw_lines = text.splitlines()
    i = 0
    while i < len(raw_lines):
        raw = raw_lines[i]
        if raw.strip() in ("---", "..."):
            i += 1
            continue
        s = _strip_comment(raw.replace("\t", "  "))
        if s.strip():
            ind = len(s) - len(s.lstrip(" "))
            body = s.strip()
            if re.search(r":\s*[|>][-+]?$", body):
                key = body.split(":", 1)[0]
                block: List[str] = []
                j = i + 1
                while j < len(raw_lines):
                    nxt = raw_lines[j]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= ind:
                        break
                    block.append(nxt.strip())
                    j += 1
                lines.append((ind, f"{key}: {json.dumps(chr(10).join(block).strip())}"))
                i = j
                continue
            lines.append((ind, body))
        i += 1
    pos = [0]

    def parse_block(indent: int) -> Any:
        if pos[0] >= len(lines):
            return None
        is_list = lines[pos[0]][1].startswith("- ") or lines[pos[0]][1] == "-"
        if is_list:
            seq: List[Any] = []
            while pos[0] < len(lines):
                ind, body = lines[pos[0]]
                if ind < indent or not (body.startswith("- ") or body == "-"):
                    break
                if ind > indent:
                    break
                item = body[1:].strip()
                pos[0] += 1
                if not item:
                    seq.append(parse_block(ind + 1) if pos[0] < len(lines) and lines[pos[0]][0] > ind else None)
                elif re.match(r"^[^'\"\[{][^:]*:(\s|$)", item):
                    # inline mapping start inside a list item
                    lines.insert(pos[0], (ind + 2, item))
                    seq.append(parse_block(ind + 2))
                else:
                    seq.append(_yaml_scalar(item))
            return seq
        mp: Dict[str, Any] = {}
        while pos[0] < len(lines):
            ind, body = lines[pos[0]]
            if ind < indent:
                break
            if ind > indent:
                pos[0] += 1
                continue
            if body.startswith("- "):
                break
            m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?)\s*:(\s+(.*))?$", body)
            if not m:
                pos[0] += 1
                continue
            key = m.group(1).strip("'\"")
            val = m.group(3)
            pos[0] += 1
            if val is None or val == "":
                if pos[0] < len(lines) and (lines[pos[0]][0] > ind or
                                            (lines[pos[0]][0] == ind and lines[pos[0]][1].startswith("- "))):
                    mp[key] = parse_block(lines[pos[0]][0])
                else:
                    mp[key] = None
            else:
                if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                    try:
                        mp[key] = json.loads(val)
                        continue
                    except ValueError:
                        pass
                mp[key] = _yaml_scalar(val)
        return mp

    if not lines:
        return {}
    return parse_block(lines[0][0])
