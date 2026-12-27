"""Ordered interval queries over immutable native ownership rows."""

from bisect import bisect_left, bisect_right


def span(row):
    if hasattr(row, "byte_span"):
        return row.byte_span
    value = row["range"]["byteOffset"]
    return value["start"], value["end"]


class RowIndex:
    """Retain row identity/order, including duplicates and equal-span wrappers."""

    def __init__(self, rows, check_deadline):
        self.check = check_deadline
        self.check()
        self.ordered = sorted(enumerate(rows), key=lambda item: span(item[1])[0])
        self.starts = [span(row)[0] for _, row in self.ordered]
        self.first = {}
        self.last = {}
        size = 1
        while size < len(rows):
            size *= 2
        self.size = size
        self.ends = [-1] * (size * 2)
        for i, (_, row) in enumerate(self.ordered):
            if i % 128 == 0:
                self.check()
            position = span(row)
            self.first.setdefault(position, row)
            self.last[position] = row
            self.ends[size + i] = position[1]
        for i in range(size - 1, 0, -1):
            self.ends[i] = max(self.ends[i * 2], self.ends[i * 2 + 1])

    def within(self, start, end, *, strict=False):
        self.check()
        lower = (
            bisect_right(self.starts, start)
            if strict
            else bisect_left(self.starts, start)
        )
        upper = (
            bisect_left(self.starts, end) if strict else bisect_right(self.starts, end)
        )
        selected = []
        for i in range(lower, upper):
            if (i - lower) % 128 == 0:
                self.check()
            ordinal, row = self.ordered[i]
            row_end = span(row)[1]
            if row_end < end or (row_end == end and not strict):
                selected.append((ordinal, row))
        selected.sort(key=lambda item: item[0])
        return [row for _, row in selected]

    def enclosing(self, start, end):
        self.check()
        selected = []
        pending = [(1, 0, self.size)]
        visited = 0
        while pending:
            node, left, right = pending.pop()
            visited += 1
            if visited % 128 == 0:
                self.check()
            if (
                left >= len(self.ordered)
                or self.starts[left] > start
                or self.ends[node] < end
            ):
                continue
            if right - left == 1:
                selected.append(self.ordered[left])
            else:
                middle = (left + right) // 2
                pending.extend(
                    ((node * 2 + 1, middle, right), (node * 2, left, middle))
                )
        selected.sort(key=lambda item: item[0])
        return [row for _, row in selected]
