"""Shared source-snippet matching helpers for the host contract checks."""

import re


def anchor_pattern(needle):
    """Regex for `needle`, tolerant of reformat spacing.

    Locates a source snippet by its token sequence separated by any
    whitespace, so a clang-format pass cannot break a pin.
    """
    return r"\s*".join(
        re.escape(tok) for tok in re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", needle)
    )


def anchor(text, needle, start=0):
    """Index of `needle` in `text`, tolerant of reformat spacing."""
    match = re.search(anchor_pattern(needle), text[start:])
    if match is None:
        raise ValueError(f"anchor not found: {needle!r}")
    return start + match.start()


def section(text, first, last):
    """Slice `text` between two anchors, tolerant of reformat spacing."""
    start = anchor(text, first)
    return text[start:anchor(text, last, start)]


def unsplit(text):
    """Rejoin adjacent literals (`@"A" @"B"`) that reformat wrapping may split."""
    return re.sub(r'"\s*@"', "", text)


def pin(text, old, new):
    """Replace one pinned source snippet, tolerant of reformat spacing."""
    match = re.search(anchor_pattern(old), text)
    if match is None:
        raise ValueError(f"pinned snippet not found: {old!r}")
    return text[:match.start()] + new + text[match.end():]


def pin_all(text, old, new):
    """Replace every pinned source snippet, tolerant of reformat spacing."""
    if re.search(anchor_pattern(old), text) is None:
        raise ValueError(f"pinned snippet not found: {old!r}")
    return re.sub(anchor_pattern(old), lambda _match: new, text)


def brace_body(source, signature):
    """Brace-matched body of `signature` (signature included)."""
    head = anchor(source, signature)
    start = anchor(source, "{", head)
    depth, end = 1, start + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[head:end]
