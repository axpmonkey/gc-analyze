"""Small building blocks the tabs share: sortable tables and labelled bars."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import override

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    QRectF,
    QSize,
    Qt,
)
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPalette
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QSizePolicy, QTableView, QWidget

type AnyIndex = QModelIndex | QPersistentModelIndex
NO_PARENT = QModelIndex()


@dataclass(frozen=True, slots=True)
class Column[Row]:
    """One table column: what a cell shows, and what sorting compares."""

    title: str
    text: Callable[[Row], str]
    sort_key: Callable[[Row], float | str | None]
    is_number: bool = True


class RowsModel[Row](QAbstractTableModel):
    """Rows of any type; cell text is made only when a cell is on screen."""

    def __init__(self, columns: list[Column[Row]]) -> None:
        super().__init__()
        self._columns = columns
        self._sorted_by: tuple[int, Qt.SortOrder] | None = None
        self.rows: list[Row] = []

    def set_rows(self, rows: list[Row]) -> None:
        """Replace the rows, keeping the column they are sorted by."""
        self.beginResetModel()
        self.rows = list(rows)
        self._sort_rows()
        self.endResetModel()

    def _sort_rows(self) -> None:
        if self._sorted_by is None:
            return
        column, order = self._sorted_by
        key = self._columns[column].sort_key
        known: list[tuple[tuple[float, str], Row]] = []
        missing: list[Row] = []
        for row in self.rows:
            value = key(row)
            if value is None:
                missing.append(row)
            else:
                sort_val = (0.0, value.casefold()) if isinstance(value, str) else (value, "")
                known.append((sort_val, row))
        known.sort(key=lambda item: item[0], reverse=order == Qt.SortOrder.DescendingOrder)
        self.rows = [row for _, row in known] + missing  # rows without a value stay last either way

    @override
    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder, /) -> None:
        self._sorted_by = (column, order) if 0 <= column < len(self._columns) else None
        self.beginResetModel()
        self._sort_rows()
        self.endResetModel()

    @override
    def rowCount(self, parent: AnyIndex = NO_PARENT, /) -> int:
        return 0 if parent.isValid() else len(self.rows)

    @override
    def columnCount(self, parent: AnyIndex = NO_PARENT, /) -> int:
        return 0 if parent.isValid() else len(self._columns)

    @override
    def data(self, index: AnyIndex, /, role: int = Qt.ItemDataRole.DisplayRole) -> object:
        column = self._columns[index.column()]
        if role == Qt.ItemDataRole.DisplayRole:
            return column.text(self.rows[index.row()])
        if role == Qt.ItemDataRole.TextAlignmentRole:
            side = Qt.AlignmentFlag.AlignRight if column.is_number else Qt.AlignmentFlag.AlignLeft
            return side | Qt.AlignmentFlag.AlignVCenter
        return None

    @override
    def headerData(
        self, section: int, orientation: Qt.Orientation, /, role: int = Qt.ItemDataRole.DisplayRole
    ) -> object:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self._columns[section].title
        return None


def table_view[Row](model: RowsModel[Row]) -> QTableView:
    """A read-only table that sorts on a click on its headers."""
    view = QTableView()
    view.setModel(model)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setAlternatingRowColors(True)
    view.setShowGrid(False)
    view.setWordWrap(False)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(view.fontMetrics().height() + 14)
    header = view.horizontalHeader()
    header.setHighlightSections(False)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)  # as given until a click
    header.setSortIndicatorClearable(False)
    view.setSortingEnabled(True)
    return view


@dataclass(frozen=True, slots=True)
class Bar:
    """One labelled bar; ``track`` draws a paler bar behind it (used, out of allocated)."""

    label: str
    value: float
    text: str
    track: float | None = None


class BarList(QWidget):
    """Horizontal bars, each with its name before it and its value written after it."""

    ROW_HEIGHT = 26
    BAR_HEIGHT = 14
    GAP = 10

    def __init__(self, color: str) -> None:
        super().__init__()
        self.bars: list[Bar] = []
        self._color = color
        self._largest = 1.0
        self._widest_label = 0
        self._widest_text = 0
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_bars(self, bars: list[Bar], color: str) -> None:
        """Show ``bars``, top to bottom."""
        self.bars, self._color = bars, color
        self._largest = max((max(bar.value, bar.track or 0.0) for bar in bars), default=1.0) or 1.0
        metrics = self.fontMetrics()
        if len(bars) > 200:
            step = (len(bars) - 1) / 199
            sample = [bars[round(i * step)] for i in range(200)]
        else:
            sample = bars
        self._widest_label = (
            max((metrics.horizontalAdvance(bar.label) for bar in sample), default=0) + 4
        )
        self._widest_text = (
            max((metrics.horizontalAdvance(bar.text) for bar in sample), default=0) + 4
        )
        self.updateGeometry()
        self.update()

    @override
    def sizeHint(self) -> QSize:
        return QSize(480, max(1, len(self.bars)) * self.ROW_HEIGHT + self.GAP)

    @override
    def minimumSizeHint(self) -> QSize:
        return QSize(260, self.sizeHint().height())

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        if not self.bars:
            return
        rect = event.rect()
        first = max(0, rect.top() // self.ROW_HEIGHT)
        last = min(len(self.bars), rect.bottom() // self.ROW_HEIGHT + 2)
        if first >= last:
            return
        visible_bars = self.bars[first:last]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        metrics = self.fontMetrics()
        widest_label = self._widest_label
        text_width = self._widest_text
        label_cap = max(40, (self.width() - text_width - 3 * self.GAP - 20) // 2)
        label_width = min(widest_label, self.width() * 2 // 5, label_cap)
        left = label_width + self.GAP
        room = max(8, self.width() - left - text_width - 2 * self.GAP)
        largest = self._largest
        ink = self.palette().color(QPalette.ColorRole.WindowText)
        fill = QColor(self._color)
        pale = QColor(self._color)
        pale.setAlpha(60)
        middle = Qt.AlignmentFlag.AlignVCenter
        for offset, bar in enumerate(visible_bars):
            index = first + offset
            top = index * self.ROW_HEIGHT
            label = metrics.elidedText(bar.label, Qt.TextElideMode.ElideRight, label_width)
            painter.setPen(ink)
            painter.drawText(
                QRectF(0, top, label_width, self.ROW_HEIGHT),
                int(Qt.AlignmentFlag.AlignRight | middle),
                label,
            )
            bar_top = top + (self.ROW_HEIGHT - self.BAR_HEIGHT) / 2
            painter.setPen(Qt.PenStyle.NoPen)
            end = float(left)
            for amount, brush in ((bar.track, pale), (bar.value, fill)):
                if not amount:
                    continue
                width = max(1.0, amount / largest * room)  # never invisible when not zero
                painter.setBrush(brush)
                radius = min(width, self.BAR_HEIGHT) / 2
                painter.drawRoundedRect(
                    QRectF(left, bar_top, width, self.BAR_HEIGHT), radius, radius
                )
                end = max(end, left + width)
            painter.setPen(ink)
            avail = max(0.0, self.width() - (end + self.GAP))
            shown_text = metrics.elidedText(bar.text, Qt.TextElideMode.ElideRight, int(avail))
            painter.drawText(
                QRectF(end + self.GAP, top, avail, self.ROW_HEIGHT),
                int(Qt.AlignmentFlag.AlignLeft | middle),
                shown_text,
            )
        painter.end()
