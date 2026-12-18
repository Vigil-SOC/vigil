"""Glue column types as a tree, and the leaf paths under each column.

Discovery reads a table's columns from Glue as name and type strings, such as
``struct<region:string,provider:string>``. This module turns a type string into
a tree and lists the paths an agent can name in SQL, each with its type.

Pure text in, values out: no AWS import and no I/O, so it can be read and tested
without a session. A type it cannot read is not an error. A missing type, a
malformed one, or a scalar word that is not one of Glue's becomes a leaf of type
``unknown``, and the column is still listed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence, Tuple

SCALAR, STRUCT, ARRAY, MAP, UNKNOWN = "scalar", "struct", "array", "map", "unknown"

# A name that can be written in SQL once lowercased: the whole name, no newline.
_PLAIN = re.compile(r"[a-z0-9_]{1,64}")
# The scalar types Athena's DDL has, which are the words Glue stores:
# https://docs.aws.amazon.com/athena/latest/ug/data-types.html
_SCALARS = frozenset(
    {
        "boolean",
        "tinyint",
        "smallint",
        "int",
        "integer",
        "bigint",
        "float",
        "double",
        "decimal",
        "char",
        "varchar",
        "string",
        "binary",
        "date",
        "timestamp",
    }
)
# The ones that take arguments: decimal(11,5), decimal(15), char(10), varchar(10).
_WITH_ARGUMENTS = frozenset({"decimal", "char", "varchar"})
_SCALAR_WORD = re.compile(
    r"(?P<word>[a-z][a-z0-9_]*)(?P<arguments>\s*\(\s*\d+\s*(?:,\s*\d+\s*)?\))?"
)
# A struct field's name when it is not quoted: everything up to its colon.
_BARE_FIELD = re.compile(r"[^:,<>`\"]+")
# Deeper than any Security Lake table, and well inside Python's recursion limit.
_MAX_DEPTH = 32

# Athena's reserved keywords for SELECT statements. One used as a name must be
# written in double quotes:
# https://docs.aws.amazon.com/athena/latest/ug/reserved-words.html
RESERVED = frozenset("""
    alter and as between by case cast constraint create cross cube
    current_catalog current_date current_path current_schema current_time
    current_timestamp current_user deallocate delete describe distinct drop else
    end escape except execute exists extract false first for from full group
    grouping having in inner insert intersect into is join json_array json_exists
    json_object json_query json_table json_value last left like listagg localtime
    localtimestamp natural normalize not null of on or order outer prepare
    recursive right rollup select skip table then trim true uescape union unnest
    using values when where with
    """.split())


@dataclass(frozen=True)
class Node:
    """One type. ``type`` is set for a scalar, ``fields`` for a struct, ``item``
    for an array, ``key`` and ``value`` for a map."""

    kind: str
    type: str = ""
    fields: Tuple[Tuple[str, "Node"], ...] = ()
    item: Optional["Node"] = None
    key: Optional["Node"] = None
    value: Optional["Node"] = None


@dataclass(frozen=True)
class Listing:
    """The leaf paths of a table, in Glue's column order then depth first, and
    how many names were left out because they cannot be shown."""

    leaves: Tuple[Tuple[str, str], ...]
    hidden: int = 0


class _Unparsed(Exception):
    pass


def plain(name: str) -> bool:
    """Whether a column or field name is a plain identifier once lowercased."""
    return isinstance(name, str) and bool(_PLAIN.fullmatch(name.lower()))


def sql_name(name: str) -> str:
    """A plain name as SQL takes it: in double quotes when Athena reserves it."""
    return f'"{name}"' if name in RESERVED else name


def sql_path(path: str) -> str:
    """A dot path of plain names as SQL takes it, each reserved part quoted."""
    return ".".join(sql_name(part) for part in path.split("."))


def parse(text: Optional[str]) -> Node:
    """A Glue type string as a tree. Glue may give a column no type, and anything
    missing or unreadable is one ``unknown`` leaf."""
    if not isinstance(text, str):
        return Node(UNKNOWN)
    source = text.lower()
    try:
        node, end = _node(source, 0, 0)
    except _Unparsed:
        return Node(UNKNOWN)
    if source[end:].strip():
        return Node(UNKNOWN)
    return node


def _skip(source: str, at: int) -> int:
    while at < len(source) and source[at].isspace():
        at += 1
    return at


def _expect(source: str, at: int, char: str) -> int:
    at = _skip(source, at)
    if at >= len(source) or source[at] != char:
        raise _Unparsed()
    return at + 1


def _node(source: str, at: int, depth: int) -> Tuple[Node, int]:
    if depth > _MAX_DEPTH:
        raise _Unparsed()
    at = _skip(source, at)
    if source.startswith("struct<", at):
        return _struct(source, at + len("struct<"), depth)
    if source.startswith("array<", at):
        item, at = _node(source, at + len("array<"), depth + 1)
        return Node(ARRAY, item=item), _expect(source, at, ">")
    if source.startswith("map<", at):
        key, at = _node(source, at + len("map<"), depth + 1)
        value, at = _node(source, _expect(source, at, ","), depth + 1)
        return Node(MAP, key=key, value=value), _expect(source, at, ">")
    found = _SCALAR_WORD.match(source, at)
    if not found or found["word"] not in _SCALARS:
        raise _Unparsed()
    if found["arguments"] and found["word"] not in _WITH_ARGUMENTS:
        raise _Unparsed()
    return Node(SCALAR, type=re.sub(r"\s+", "", found.group())), found.end()


def _field_name(source: str, at: int) -> Tuple[str, int]:
    """A struct field's name, quoted or not. A name that could not be shown, such
    as one holding a space, is still read: its struct keeps its other fields."""
    at = _skip(source, at)
    if at < len(source) and source[at] in '`"':
        quote = source[at]
        name: List[str] = []
        at += 1
        while at < len(source):
            if source[at] == quote:
                if source.startswith(quote * 2, at):
                    name.append(quote)
                    at += 2
                    continue
                return "".join(name), at + 1
            name.append(source[at])
            at += 1
        raise _Unparsed()
    found = _BARE_FIELD.match(source, at)
    if not found or not found.group().strip():
        raise _Unparsed()
    return found.group().strip(), found.end()


def _struct(source: str, at: int, depth: int) -> Tuple[Node, int]:
    fields: List[Tuple[str, Node]] = []
    while True:
        name, at = _field_name(source, at)
        node, at = _node(source, _expect(source, at, ":"), depth + 1)
        fields.append((name, node))
        at = _skip(source, at)
        if at < len(source) and source[at] == ",":
            at += 1
            continue
        return Node(STRUCT, fields=tuple(fields)), _expect(source, at, ">")


def type_text(node: Node) -> str:
    """A type in Glue's words. A struct is named, not spelled out: its fields are
    listed as paths of their own."""
    if node.kind == SCALAR:
        return node.type
    if node.kind == ARRAY and node.item is not None:
        return f"array<{type_text(node.item)}>"
    if node.kind == MAP and node.key is not None and node.value is not None:
        return f"map<{type_text(node.key)},{type_text(node.value)}>"
    return node.kind


def _usable(name: str, scrub: Callable[[str], str]) -> bool:
    return plain(name) and scrub(name) == name


def columns(
    pairs: Sequence[Tuple[str, Optional[str]]], scrub: Callable[[str], str]
) -> Tuple[Tuple[Tuple[str, Node], ...], int]:
    """Each column that can be shown, as its lowercased name and parsed type, in
    Glue's order, and how many were left out."""
    shown: List[Tuple[str, Node]] = []
    hidden = 0
    for name, glue_type in pairs:
        lowered = name.lower() if isinstance(name, str) else ""
        if _usable(lowered, scrub):
            shown.append((lowered, parse(glue_type)))
        else:
            hidden += 1
    return tuple(shown), hidden


def mark(name: str, node: Node) -> str:
    """A column in a summary, marked by kind and not opened: ``api{}`` a struct,
    ``resources[]`` an array, ``unmapped<>`` a map, ``time (bigint)`` a scalar
    that is not a string, and a string by its name alone."""
    shown = sql_name(name)
    if node.kind == STRUCT:
        return f"{shown}{{}}"
    if node.kind == ARRAY:
        return f"{shown}[]"
    if node.kind == MAP:
        return f"{shown}<>"
    if node.kind == SCALAR and node.type == "string":
        return shown
    return f"{shown} ({type_text(node)})"


def opened(name: str, node: Node, scrub: Callable[[str], str]) -> str:
    """A column in a summary with every field under it:
    ``api{response{error, message}, operation}``, and for an array of structs
    ``resources[]{uid, type}``. A field that cannot be shown is counted inside
    its struct (``+1 not shown``), so a list never reads as complete when it is
    not."""
    inner = node.item if node.kind == ARRAY and node.item is not None else node
    if inner.kind != STRUCT:
        return mark(name, node)
    parts: List[str] = []
    hidden = 0
    for field, child in inner.fields:
        if _usable(field, scrub):
            parts.append(opened(field, child, scrub))
        else:
            hidden += 1
    if hidden:
        parts.append(f"+{hidden} not shown")
    brackets = "[]" if node.kind == ARRAY else ""
    return f"{sql_name(name)}{brackets}{{{', '.join(parts)}}}"


def field(node: Optional[Node], *path: str) -> Optional[Node]:
    """The node at a dot path under a struct, or None when the path is not there."""
    for part in path:
        if node is None or node.kind != STRUCT:
            return None
        node = dict(node.fields).get(part)
    return node


CHILD, DEEPER, RESOLVES, NOT_FOUND = "child", "deeper", "resolves", "not_found"


@dataclass(frozen=True)
class Unresolved:
    """What the catalogue says about a name a query could not resolve.

    ``CHILD``: the name starts at a column and a later part is missing.
    ``parent`` is the deepest struct that resolved and ``children`` its fields.
    ``DEEPER``: a one-part name that is no column but ends a path. ``RESOLVES``:
    the whole name is in the catalogue. ``NOT_FOUND``: none of these.
    ``listed`` holds catalogue paths with the same ending, each with its type.
    Every name here is spelled for display, a reserved part in double quotes.
    """

    kind: str
    parent: str = ""
    children: Tuple[str, ...] = ()
    listed: Tuple[Tuple[str, str], ...] = ()


def _paths(
    columns: Sequence[Tuple[str, Node]], scrub: Callable[[str], str]
) -> List[Tuple[str, str]]:
    """Every dot path SQL can name as it stands, structs included, with its
    type. Nothing under an array is listed: its fields need UNNEST first."""
    found: List[Tuple[str, str]] = []

    def walk(path: str, node: Node) -> None:
        found.append((path, type_text(node)))
        if node.kind == STRUCT:
            for name, child in node.fields:
                if _usable(name, scrub):
                    walk(f"{path}.{name}", child)

    for name, node in columns:
        walk(name, node)
    return found


def unresolved(
    columns: Sequence[Tuple[str, Node]], name: str, scrub: Callable[[str], str]
) -> Unresolved:
    """Walk a dotted name through a table's parsed columns and say where it
    stops. ``columns`` is what ``columns()`` returned, so every name in it can
    be shown. Only catalogue facts come back: no guess at what was meant."""
    parts = name.split(".")
    top = dict(columns)
    paths = _paths(columns, scrub)
    if parts[0] not in top:
        if len(parts) == 1:
            ending = sorted(
                (p for p in paths if p[0].endswith(f".{name}")),
                key=lambda p: (len(p[0]), p[0]),
            )
            if ending:
                return Unresolved(
                    DEEPER, listed=tuple((sql_path(p), t) for p, t in ending[:3])
                )
        return Unresolved(NOT_FOUND)
    node = top[parts[0]]
    for at, part in enumerate(parts[1:], start=1):
        child = dict(node.fields).get(part) if node.kind == STRUCT else None
        if child is None or not _usable(part, scrub):
            if node.kind != STRUCT:
                return Unresolved(NOT_FOUND)
            # Raw names are matched; what is returned is spelled as SQL needs.
            parent = sql_path(".".join(parts[:at]))
            children = tuple(sql_name(n) for n, _ in node.fields if _usable(n, scrub))
            # The same ending elsewhere, with the parent's own name in it
            # (session.uid for actor.session.uid). A bare leaf name is no match:
            # many structs have a uid. Cited only when exactly one path fits.
            listed: Tuple[Tuple[str, str], ...] = ()
            for size in range(len(parts) - 1, 1, -1):
                tail = ".".join(parts[-size:])
                same = [
                    p
                    for p in paths
                    if p[0] != name and (p[0] == tail or p[0].endswith(f".{tail}"))
                ]
                if same:
                    if len(same) == 1:
                        listed = ((sql_path(same[0][0]), same[0][1]),)
                    break
            return Unresolved(CHILD, parent, children, listed)
        node = child
    return Unresolved(RESOLVES)


def flatten(
    columns: Sequence[Tuple[str, Optional[str]]],
    partitions: Sequence[Tuple[str, Optional[str]]],
    scrub: Callable[[str], str],
) -> Listing:
    """Every leaf path of a table with its type, from ``(name, Glue type)`` pairs.

    A struct field extends the path with a dot (``api.operation``). An array of
    structs adds ``[]`` before its fields (``resources[].uid``); any other array
    is a leaf. A map is a leaf, and a struct inside a map is not opened. A
    partition key's type ends with the word ``partition``.

    A name is listed only when it can be used as it is shown: it is a plain
    identifier, and ``scrub`` leaves it unchanged. ``scrub`` is the server's own
    (``lake.scrub``) and is not optional, so no listing skips it. Any other name
    is counted in ``hidden`` and left out with everything under it, and the
    fields beside it stay. A part Athena reserves is shown in double quotes, as
    SQL needs it (``"end".line``).
    """
    leaves: List[Tuple[str, str]] = []
    hidden = 0

    def usable(name: str) -> bool:
        return _usable(name, scrub)

    def walk(path: str, node: Node, suffix: str) -> None:
        nonlocal hidden
        if node.kind == STRUCT:
            for name, child in node.fields:
                if usable(name):
                    walk(f"{path}.{sql_name(name)}", child, suffix)
                else:
                    hidden += 1
        elif node.kind == ARRAY and node.item is not None and node.item.kind == STRUCT:
            walk(f"{path}[]", node.item, suffix)
        else:
            leaves.append((path, type_text(node) + suffix))

    for group, suffix in ((columns, ""), (partitions, " partition")):
        for name, glue_type in group:
            lowered = name.lower() if isinstance(name, str) else ""
            if usable(lowered):
                walk(sql_name(lowered), parse(glue_type), suffix)
            else:
                hidden += 1
    return Listing(tuple(leaves), hidden)
