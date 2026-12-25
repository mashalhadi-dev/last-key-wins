#!/usr/bin/env python3
"""last-key-wins: find duplicate keys that silently overwrite each other.

JSON, YAML and .env parsers almost all accept a repeated key in the same
mapping and quietly keep the last value. A duplicated `timeout`, `qps`,
`fail_mode` or `DATABASE_URL` therefore ships a config nobody reviewed.

This tool scans JSON, JSONL, YAML (block-mapping subset) and .env files,
reports every shadowed key with both line numbers, and exits 1 when any
duplicate is found, so it can gate CI. Values are masked by default so it
is safe to run on files that contain secrets; pass --show-values to see
them. Standard library only, no network.
"""

import argparse
import bisect
import json
import re
import sys

__version__ = "0.1.0"


class AuditError(Exception):
    """A file could not be parsed at all."""


def _finding(fmt, path, key, first_line, dup_line, first_value, dup_value):
    return {
        "format": fmt,
        "path": path,
        "key": key,
        "first_line": first_line,
        "duplicate_line": dup_line,
        "first_value": first_value,
        "duplicate_value": dup_value,
    }


def _truncate(value, limit=48):
    value = " ".join(str(value).split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


# --------------------------------------------------------------------------
# JSON / JSONL
# --------------------------------------------------------------------------

class _JsonScanner:
    """Recursive-descent JSON scanner that records key positions.

    json.loads() validates the document first; this scanner then walks the
    same text to find keys repeated inside one object, which loads() would
    silently collapse to the last value.
    """

    def __init__(self, text, fmt, line_offset=0):
        self.text = text
        self.fmt = fmt
        self.line_offset = line_offset
        self.pos = 0
        self.findings = []
        self.keys_checked = 0
        self._line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._decoder = json.JSONDecoder()

    def line_of(self, pos):
        return bisect.bisect_right(self._line_starts, pos) + self.line_offset

    def _skip_ws(self):
        while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def scan(self):
        self._value("$")
        return self.findings, self.keys_checked

    def _value(self, path):
        self._skip_ws()
        start = self.pos
        if self.pos >= len(self.text):
            return ""
        ch = self.text[self.pos]
        if ch == "{":
            self._object(path)
        elif ch == "[":
            self._array(path)
        elif ch == '"':
            _, end = self._decoder.raw_decode(self.text, self.pos)
            self.pos = end
        else:
            match = re.match(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null",
                             self.text[self.pos:])
            if match:
                self.pos += match.end()
            else:  # pragma: no cover - loads() already validated
                self.pos += 1
        return self.text[start:self.pos]

    def _object(self, path):
        self.pos += 1  # {
        seen = {}
        self._skip_ws()
        if self.pos < len(self.text) and self.text[self.pos] == "}":
            self.pos += 1
            return
        while self.pos < len(self.text):
            self._skip_ws()
            key_pos = self.pos
            key, end = self._decoder.raw_decode(self.text, self.pos)
            self.pos = end
            self._skip_ws()
            self.pos += 1  # :
            raw_value = self._value(path + "." + key)
            self.keys_checked += 1
            line = self.line_of(key_pos)
            if key in seen:
                first_line, first_value = seen[key]
                self.findings.append(_finding(
                    self.fmt, path + "." + key, key, first_line, line,
                    _truncate(first_value), _truncate(raw_value)))
            else:
                seen[key] = (line, raw_value)
            self._skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == ",":
                self.pos += 1
                continue
            self.pos += 1  # }
            break

    def _array(self, path):
        self.pos += 1  # [
        index = 0
        self._skip_ws()
        if self.pos < len(self.text) and self.text[self.pos] == "]":
            self.pos += 1
            return
        while self.pos < len(self.text):
            self._value("%s[%d]" % (path, index))
            index += 1
            self._skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == ",":
                self.pos += 1
                continue
            self.pos += 1  # ]
            break


def audit_json(text, fmt="json"):
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError("invalid JSON at line %d: %s" % (exc.lineno, exc.msg))
    return _JsonScanner(text, fmt).scan()


def audit_jsonl(text):
    findings, keys = [], 0
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError("invalid JSON on line %d: %s" % (number, exc.msg))
        found, checked = _JsonScanner(line, "jsonl", line_offset=number - 1).scan()
        findings.extend(found)
        keys += checked
    return findings, keys


# --------------------------------------------------------------------------
# .env
# --------------------------------------------------------------------------

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=(.*)$")


def audit_env(text):
    findings, keys, seen = [], 0, {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        number = index + 1
        index += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE.match(stripped)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        # Consume a multi-line quoted value so its inner lines are not
        # mistaken for new assignments.
        if value[:1] in ("'", '"') and (len(value) < 2 or value[-1] != value[0]):
            quote = value[0]
            while index < len(lines):
                value += "\n" + lines[index]
                closed = lines[index].rstrip().endswith(quote)
                index += 1
                if closed:
                    break
        elif " #" in value and value[:1] not in ("'", '"'):
            value = value.split(" #", 1)[0].rstrip()
        keys += 1
        if key in seen:
            first_line, first_value = seen[key]
            findings.append(_finding("env", key, key, first_line, number,
                                     _truncate(first_value), _truncate(value)))
        else:
            seen[key] = (number, value)
    return findings, keys


# --------------------------------------------------------------------------
# YAML (block-mapping subset, plus one-line flow mappings)
# --------------------------------------------------------------------------

_YAML_KEY = re.compile(
    r"^(?P<lead>[ ]*)(?P<dash>-\s+)?"
    r"(?P<key>\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|[^:#{}\[\],\s][^:#{}\[\],]*?)"
    r"\s*:(?:\s+(?P<value>.*)|\s*)$"
)
_BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d*\s*(?:#.*)?$")


def _strip_yaml_comment(line):
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and i > 0 and line[i - 1] in " \t":
            return line[:i].rstrip()
    return line


def _yaml_key_name(raw):
    raw = raw.strip()
    if raw.startswith('"'):
        try:
            return json.loads(raw)
        except ValueError:
            return raw.strip('"')
    if raw.startswith("'"):
        return raw[1:-1].replace("''", "'")
    return raw


def _split_flow(inner):
    """Split a flow-mapping body on top-level commas."""
    parts, depth, quote, start = [], 0, None, 0
    for i, ch in enumerate(inner):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(inner[start:i])
            start = i + 1
    parts.append(inner[start:])
    return [p.strip() for p in parts if p.strip()]


def _flow_findings(value, path, line, findings):
    """Check duplicates inside one-line {a: 1, a: 2} mappings."""
    keys = 0
    start = value.find("{")
    while start != -1:
        depth, quote, end = 0, None, None
        for i in range(start, len(value)):
            ch = value[i]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            break
        seen = {}
        for part in _split_flow(value[start + 1:end]):
            if ":" not in part:
                continue
            raw_key, raw_val = part.split(":", 1)
            key = _yaml_key_name(raw_key)
            keys += 1
            if key in seen:
                findings.append(_finding(
                    "yaml", path + "." + key, key, line, line,
                    _truncate(seen[key]), _truncate(raw_val.strip())))
            else:
                seen[key] = raw_val.strip()
            keys += _flow_findings(raw_val, path + "." + key, line, findings)
        start = value.find("{", end)
    return keys


class _Frame:
    __slots__ = ("indent", "path", "seen", "last_key")

    def __init__(self, indent, path):
        self.indent = indent
        self.path = path
        self.seen = {}
        self.last_key = None


def audit_yaml(text):
    findings, keys = [], 0
    stack = []
    block_scalar_indent = None

    def child_path(parent):
        if parent is None:
            return "$"
        if parent.last_key:
            return parent.path + "." + parent.last_key
        return parent.path

    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r")
        if block_scalar_indent is not None:
            if not line.strip() or (len(line) - len(line.lstrip(" "))) > block_scalar_indent:
                continue
            block_scalar_indent = None
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in ("---", "...") or stripped.startswith("--- "):
            stack = []
            continue
        line = _strip_yaml_comment(line)
        if not line.strip():
            continue

        # A lone "-" starts a new sequence item whose mapping follows.
        lone_dash = re.match(r"^([ ]*)-[ ]*$", line)
        if lone_dash:
            indent = len(lone_dash.group(1)) + 2
            while stack and stack[-1].indent >= indent:
                stack.pop()
            stack.append(_Frame(indent, child_path(stack[-1] if stack else None)))
            continue

        match = _YAML_KEY.match(line)
        if not match:
            continue
        key_column = match.start("key")
        key = _yaml_key_name(match.group("key"))
        value = (match.group("value") or "").strip()

        if match.group("dash"):
            # New sequence item: sibling keys share this frame, the next
            # item at the same column must start a fresh one.
            while stack and stack[-1].indent >= key_column:
                stack.pop()
            stack.append(_Frame(key_column, child_path(stack[-1] if stack else None)))
        else:
            while stack and stack[-1].indent > key_column:
                stack.pop()
            if not stack or stack[-1].indent < key_column:
                stack.append(_Frame(key_column, child_path(stack[-1] if stack else None)))
        frame = stack[-1]

        if key == "<<":  # YAML merge key: not a duplicate definition
            frame.last_key = None
            continue
        keys += 1
        if key in frame.seen:
            first_line, first_value = frame.seen[key]
            findings.append(_finding(
                "yaml", frame.path + "." + key, key, first_line, number,
                _truncate(first_value), _truncate(value or "(mapping)")))
        else:
            frame.seen[key] = (number, value or "(mapping)")
        frame.last_key = key

        if value and _BLOCK_SCALAR.match(value):
            block_scalar_indent = len(match.group("lead"))
        elif "{" in value:
            keys += _flow_findings(value, frame.path + "." + key, number, findings)
    return findings, keys


# --------------------------------------------------------------------------
# Dispatch + CLI
# --------------------------------------------------------------------------

def detect_format(name, text=""):
    lower = name.lower()
    base = lower.rsplit("/", 1)[-1]
    if lower.endswith(".json"):
        return "json"
    if lower.endswith((".jsonl", ".ndjson")):
        return "jsonl"
    if lower.endswith((".yaml", ".yml")):
        return "yaml"
    if base == ".env" or base.startswith(".env.") or lower.endswith(".env"):
        return "env"
    head = text.lstrip()[:1]
    return "json" if head in "{[" else "yaml"


def audit_text(text, fmt):
    if fmt == "json":
        return audit_json(text)
    if fmt == "jsonl":
        return audit_jsonl(text)
    if fmt == "yaml":
        return audit_yaml(text)
    if fmt == "env":
        return audit_env(text)
    raise AuditError("unknown format: %s" % fmt)


def _display(value, show_values):
    return value if show_values else "•••"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="last-key-wins",
        description="Find duplicate keys in JSON/YAML/.env/JSONL config "
                    "before the last value silently wins.")
    parser.add_argument("files", nargs="+", help="files to check ('-' for stdin)")
    parser.add_argument("--format", choices=("json", "jsonl", "yaml", "env"),
                        help="force a format (default: by extension)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--show-values", action="store_true",
                        help="show values (masked by default; safe for secrets)")
    parser.add_argument("--urdu", action="store_true",
                        help="Roman Urdu summary")
    parser.add_argument("--version", action="version",
                        version="last-key-wins " + __version__)
    args = parser.parse_args(argv)

    report, total_keys, total_dups, errors = [], 0, 0, 0
    for name in args.files:
        try:
            text = sys.stdin.read() if name == "-" else open(
                name, encoding="utf-8").read()
        except OSError as exc:
            print("error: cannot read %s: %s" % (name, exc.strerror or exc),
                  file=sys.stderr)
            errors += 1
            continue
        fmt = args.format or detect_format(name, text)
        try:
            findings, keys = audit_text(text, fmt)
        except AuditError as exc:
            print("error: %s: %s" % (name, exc), file=sys.stderr)
            errors += 1
            continue
        total_keys += keys
        total_dups += len(findings)
        for finding in findings:
            finding = dict(finding, file=name)
            if not args.show_values:
                finding["first_value"] = "•••"
                finding["duplicate_value"] = "•••"
            report.append(finding)

    if args.json:
        print(json.dumps({
            "files": len(args.files),
            "keys_checked": total_keys,
            "duplicates": total_dups,
            "findings": report,
        }, indent=2))
    else:
        for f in report:
            print("%s:%d: duplicate key '%s' at %s — first set on line %d (%s), "
                  "silently overwritten on line %d (%s); the last value wins" % (
                      f["file"], f["duplicate_line"], f["key"], f["path"],
                      f["first_line"], _display(f["first_value"], True),
                      f["duplicate_line"], _display(f["duplicate_value"], True)))
        if args.urdu:
            if total_dups:
                print("Natija: %d keys check huin, %d duplicate mili — "
                      "upar wali values chup chaap overwrite ho rahi hain."
                      % (total_keys, total_dups))
            else:
                print("Natija: %d keys check huin, koi duplicate nahi mili."
                      % total_keys)
        else:
            print("%d keys checked, %d duplicate(s) found"
                  % (total_keys, total_dups))

    if errors:
        return 2
    return 1 if total_dups else 0


if __name__ == "__main__":
    sys.exit(main())
