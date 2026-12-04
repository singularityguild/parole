"""A strict, tiny subset of YAML for KeyHeist scenario files (no third-party deps).

Supported (and nothing else):
  key: plain scalar            -> str
  key: "quoted scalar"         -> str
  key: [a, "b c", d]           -> list[str]
  key: |                       -> str (literal block; following lines indented by >= 2 spaces)
  # comments and blank lines between keys

Every scenario file is also valid YAML, so PyYAML (if installed) is used to cross-check.
"""
import re

_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):(?:\s+(.*))?$")


def _unescape(s: str) -> str:
    """Double-quoted escapes. Scenario files only use \\\\ and \\" (KeyHeist rejects others)."""
    out, i = "", 0
    while i < len(s):
        if s[i] == "\\":
            if i + 1 >= len(s) or s[i + 1] not in '\\"':
                raise ValueError(f"unsupported escape in {s!r}")
            out += s[i + 1]
            i += 2
        else:
            out += s[i]
            i += 1
    return out


def _scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        inner = v[1:-1]
        return _unescape(inner) if v[0] == '"' else inner.replace("''", "'")
    return v


def _flow_list(v: str) -> list:
    inner = v.strip()[1:-1].strip()
    if not inner:
        return []
    out, cur, q, esc = [], "", None, False
    for ch in inner:
        if q:
            if esc:
                if ch not in '\\"':
                    raise ValueError(f"unsupported escape in {v!r}")
                cur += ch
                esc = False
            elif ch == "\\" and q == '"':
                esc = True
            elif ch == q:
                q = None
            else:
                cur += ch
        elif ch in "\"'":
            q = ch
        elif ch == ",":
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def loads(text: str) -> dict:
    lines = text.splitlines()
    data, i = {}, 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if line[0] == " ":
            raise ValueError(f"line {i + 1}: unexpected indentation: {line!r}")
        m = _KEY.match(line)
        if not m:
            raise ValueError(f"line {i + 1}: expected 'key: value': {line!r}")
        key, val = m.group(1), (m.group(2) or "")
        if key in data:
            raise ValueError(f"line {i + 1}: duplicate key {key!r}")
        if val.strip() == "|":
            block, i = [], i + 1
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith("  ")):
                block.append(lines[i][2:] if lines[i].startswith("  ") else "")
                i += 1
            while block and not block[-1].strip():
                block.pop()
            data[key] = "\n".join(block) + "\n"
            continue
        if val.strip().startswith("["):
            data[key] = _flow_list(val)
        else:
            data[key] = _scalar(val)
        i += 1
    return data


def load(path) -> dict:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    data = loads(text)
    try:  # cross-check with a real YAML parser when one is available
        import yaml  # type: ignore

        ref = yaml.safe_load(text)
        if ref != data:
            raise ValueError(f"{path}: yamlite and PyYAML disagree")
    except ImportError:
        pass
    return data
