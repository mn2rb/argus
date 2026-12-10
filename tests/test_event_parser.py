import gzip
import json
from pathlib import Path

from preprocessing.event_parser import (
    COMPACT_SUFFIX,
    parse_cape_report,
    read_cape_traces,
)
from preprocessing.process_grouper import group_events_by_process


def test_parse_cape_report_and_group_order():
    report = {
        "avclass_detection": "TestFam",
        "behavior": {
            "processes": [
                {
                    "process_id": 4,
                    "process_name": "sample.exe",
                    "first_seen": "1.0",
                    "calls": [
                        {"api": "NtReadFile", "arguments": [], "timestamp": "1.0"},
                        {"api": "WriteFile", "arguments": [], "timestamp": "1.1"},
                        {"api": "connect", "arguments": [], "timestamp": "1.2"},
                    ],
                }
            ]
        },
    }

    events = parse_cape_report(report, "sample")
    traces = group_events_by_process(events, min_events=3, max_events=2000)

    assert len(traces) == 1
    trace = traces[0]
    assert trace.source_pid == 4
    assert trace.family == "TestFam"
    assert [event["event_type"] for event in trace.events] == [
        "ProcessCreate",
        "FileRead",
        "FileWrite",
        "NetworkConnect",
    ]


def test_compact_report_roundtrip_and_filtering(tmp_path: Path):
    target = tmp_path / ("sample" + COMPACT_SUFFIX)
    rows = [
        [10, "start-a", "good.exe", "Benign", ["ProcessCreate", "FileRead", "FileWrite"], {}],
        [11, "start-b", "short.exe", "Benign", ["FileRead"], {}],
        [12, "start-c", "life.exe", "Benign", ["ProcessCreate", "ProcessTerminate"], {}],
        [13, "start-d", "bogus.exe", "Benign", ["NotAnArgusEvent", "FileRead", "FileWrite"], {}],
    ]
    target.write_bytes(gzip.compress(json.dumps(rows).encode()))

    traces = read_cape_traces(target, label="benign", min_events=3, max_events=2000)

    assert len(traces) == 1
    assert traces[0].source_pid == 10
    assert traces[0].label == "benign"
    assert [event["event_type"] for event in traces[0].events] == [
        "ProcessCreate",
        "FileRead",
        "FileWrite",
    ]
