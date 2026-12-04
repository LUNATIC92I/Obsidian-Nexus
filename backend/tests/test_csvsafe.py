"""Exported CSV cannot carry spreadsheet formulas from log data."""
import csv
import io
from types import SimpleNamespace

from onx.core import csvsafe
from onx.reports.exporters import to_csv


def test_cells():
    assert csvsafe.row(["=cmd|' /C calc'!A0", "+1", "-2+3", "@SUM(A1)", "\t=x", "plain", -5, 3.2, None]) == \
        ["'=cmd|' /C calc'!A0", "'+1", "'-2+3", "'@SUM(A1)", "'\t=x", "plain", -5, 3.2, None]


def test_report_csv_neutralises_event_fields():
    r = SimpleNamespace(content={"sections": [{"title": "Events", "type": "table",
                                               "data": [{"host": "ws-1", "command_line": '=HYPERLINK("http://x.example","open")'}]}]})
    rows = list(csv.reader(io.StringIO(to_csv(r).decode())))
    assert rows[2] == ["ws-1", '\'=HYPERLINK("http://x.example","open")']
