"""A minimal YAML subset parser — just enough for policy.yaml.

Supports: comments, nested mappings by indentation, lists of mappings,
block lists of scalars, inline flow maps ``{a: 1}`` and lists ``[a, b]``,
quoted/plain scalars, ints, floats, booleans, null. Anything outside the
subset raises YamlError so a malformed policy fails closed, never open.
"""
from __future__ import annotations

import re
from typing import Any


class YamlError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _scalar(text: str) -> Any:
    text = text.strip()
    if text == "" or text in ("~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _split_flow(inner: str) -> list[str]:
    parts, depth, cur, in_s, in_d = [], 0, "", False, False
    for ch in inner:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
                continue
        cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


def _flow(text: str) -> Any:
    text = text.strip()
    if text.startswith("{"):
        if not text.endswith("}"):
            raise YamlError(f"unterminated flow map: {text!r}")
        out: dict[str, Any] = {}
        inner = text[1:-1].strip()
        if inner:
            for part in _split_flow(inner):
                if ":" not in part:
                    raise YamlError(f"bad flow map entry: {part!r}")
                k, v = part.split(":", 1)
                out[str(_scalar(k))] = _flow(v)
        return out
    if text.startswith("["):
        if not text.endswith("]"):
            raise YamlError(f"unterminated flow list: {text!r}")
        inner = text[1:-1].strip()
        return [_flow(p) for p in _split_flow(inner)] if inner else []
    return _scalar(text)


class _Line:
    __slots__ = ("indent", "text", "no")

    def __init__(self, indent: int, text: str, no: int):
        self.indent, self.text, self.no = indent, text, no


def _parse_block(lines: list[_Line], i: int, indent: int) -> tuple[Any, int]:
    if i >= len(lines):
        return None, i
    if lines[i].text.startswith("- ") or lines[i].text == "-":
        return _parse_list(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_list(lines: list[_Line], i: int, indent: int) -> tuple[list[Any], int]:
    out: list[Any] = []
    while i < len(lines) and lines[i].indent == indent and (
        lines[i].text.startswith("- ") or lines[i].text == "-"
    ):
        rest = lines[i].text[1:].strip()
        if not rest:
            i += 1
            if i < len(lines) and lines[i].indent > indent:
                val, i = _parse_block(lines, i, lines[i].indent)
                out.append(val)
            else:
                out.append(None)
        elif ":" in rest and not rest.startswith(("{", "[", '"', "'")):
            # Inline first key of a mapping; rewrite as a virtual line.
            virtual = _Line(indent + 2, rest, lines[i].no)
            sub = [virtual]
            i += 1
            while i < len(lines) and lines[i].indent > indent:
                sub.append(lines[i])
                i += 1
            val, used = _parse_map(sub, 0, indent + 2)
            if used != len(sub):
                raise YamlError(f"line {sub[used].no}: bad indentation in list item")
            out.append(val)
        else:
            out.append(_flow(rest))
            i += 1
    return out, i


def _parse_map(lines: list[_Line], i: int, indent: int) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    while i < len(lines) and lines[i].indent == indent:
        text = lines[i].text
        if text.startswith("- "):
            break
        if ":" not in text:
            raise YamlError(f"line {lines[i].no}: expected 'key: value', got {text!r}")
        key, _, rest = text.partition(":")
        key = str(_scalar(key))
        rest = rest.strip()
        i += 1
        if rest:
            out[key] = _flow(rest)
        elif i < len(lines) and lines[i].indent > indent:
            out[key], i = _parse_block(lines, i, lines[i].indent)
        elif i < len(lines) and lines[i].indent == indent and lines[i].text.startswith("- "):
            out[key], i = _parse_list(lines, i, indent)
        else:
            out[key] = None
    return out, i


def parse(text: str) -> Any:
    lines: list[_Line] = []
    for no, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError(f"line {no}: tabs not allowed for indentation")
        stripped = _strip_comment(raw)
        if not stripped.strip() or stripped.strip() == "---":
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append(_Line(indent, stripped.strip(), no))
    if not lines:
        return None
    value, used = _parse_block(lines, 0, lines[0].indent)
    if used != len(lines):
        raise YamlError(f"line {lines[used].no}: unexpected indentation")
    return value
