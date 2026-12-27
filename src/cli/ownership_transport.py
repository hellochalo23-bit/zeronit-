"""Lossless source-backed native records; source text is retained only once."""

from array import array
from bisect import bisect_right
from collections.abc import Mapping
import sys


_TEXT, _RANGE, _LINES, _COUNTS = (object() for _ in range(4))


class SourceView:
    __slots__ = ("source", "starts", "continuations", "__weakref__")

    def __init__(self, source):
        source.decode("utf8")  # Invalid encodings must never produce approximate positions.
        self.source = source
        self.starts = array("I", [0])
        self.continuations = array("I")
        for i, byte in enumerate(source):
            if byte == 10:
                self.starts.append(i + 1)
            elif byte & 0xC0 == 0x80:
                self.continuations.append(i)

    def point(self, offset):
        if type(offset) is not int or not 0 <= offset <= len(self.source):
            raise ValueError("Invalid ownership source offset")
        if offset < len(self.source) and self.source[offset] & 0xC0 == 0x80:
            raise ValueError("Ownership offset splits a UTF-8 character")
        line = bisect_right(self.starts, offset) - 1
        start = self.starts[line]
        column = offset - start - (
            bisect_right(self.continuations, offset - 1)
            - bisect_right(self.continuations, start - 1)
        )
        return {"line": line, "column": column}

    def range(self, position):
        start, end = position
        return {"byteOffset": {"start": start, "end": end},
                "start": self.point(start), "end": self.point(end)}

    def lines(self, position):
        start, end = position
        first = self.starts[bisect_right(self.starts, start) - 1]
        after = bisect_right(self.starts, end)
        last = self.starts[after] - 1 if after < len(self.starts) else len(self.source)
        return self.source[first:last].decode("utf8")

    def counts(self, position):
        start, end = position
        after = bisect_right(self.starts, end)
        last = self.starts[after] - 1 if after < len(self.starts) else len(self.source)
        return {"leading": self.point(start)["column"],
                "trailing": self.point(last)["column"] - self.point(end)["column"]}


class SourceRecord(Mapping):
    __slots__ = ("view", "byte_span", "keys_tuple", "values")

    def __init__(self, view, position, keys, values):
        self.view, self.byte_span = view, position
        self.keys_tuple, self.values = keys, values

    def __iter__(self):
        return iter(self.keys_tuple)

    def __len__(self):
        return len(self.keys_tuple)

    def __getitem__(self, key):
        try:
            value = self.values[self.keys_tuple.index(key)]
        except ValueError:
            raise KeyError(key) from None
        if value is _TEXT:
            return self.view.source[slice(*self.byte_span)].decode("utf8")
        if value is _RANGE:
            return self.view.range(self.byte_span)
        if value is _LINES:
            return self.view.lines(self.byte_span)
        if value is _COUNTS:
            return self.view.counts(self.byte_span)
        return value


class RecordPacker:
    """Intern spans and shapes, never rows; no owner/source-reference cycles."""

    def __init__(self, source):
        self.view = SourceView(source)
        self.shapes = {}
        self.spans = {}

    def pack(self, value):
        if isinstance(value, list):
            return [self.pack(item) for item in value]
        if not isinstance(value, dict):
            return sys.intern(value) if isinstance(value, str) and len(value) < 64 else value
        if not {"text", "range"} <= value.keys():
            return {sys.intern(k): self.pack(v) for k, v in value.items()}
        native_range = value["range"]
        offsets = native_range["byteOffset"]
        position = offsets["start"], offsets["end"]
        if position[0] > position[1] or native_range != self.view.range(position):
            raise ValueError("Ownership source range mismatch")
        if value["text"] != self.view.source[slice(*position)].decode("utf8"):
            raise ValueError("Ownership source text mismatch")
        keys = self.shapes.setdefault(tuple(value), tuple(value))
        values = []
        for key, item in value.items():
            if key == "text":
                item = _TEXT
            elif key == "range":
                item = _RANGE
            elif key == "lines" and item == self.view.lines(position):
                item = _LINES
            elif key == "charCount" and item == self.view.counts(position):
                item = _COUNTS
            else:
                item = self.pack(item)
            values.append(item)
        record = SourceRecord(self.view, position, keys, tuple(values))
        # Captures and labels recur across roles; top-level rows stay distinct.
        if set(value) <= {"text", "range", "style"}:
            return self.spans.setdefault((position, keys, value.get("style")), record)
        return record


def materialize(value):
    """Return ordinary JSON values only at the public finding boundary."""
    if isinstance(value, Mapping):
        return {key: materialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [materialize(item) for item in value]
    return value
