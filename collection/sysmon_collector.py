from collections import deque
import json
from pathlib import Path
import socket
import time
import xml.etree.ElementTree as ET
import requests

try:
    import win32evtlog
except ImportError:
    win32evtlog = None

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
API_URL = "http://localhost:8000/api/v1/telemetry/events"
RAW_OUTPUT = Path("data/raw/sysmon_events.jsonl")

BATCH_SIZE = 100
MAX_BUFFER_SIZE = 5000
POLL_INTERVAL = 2

HOSTNAME = socket.gethostname()
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def check_sysmon() -> bool:
    """Check that Sysmon's event channel is accessible."""
    if win32evtlog is None:
        print("pywin32 is not installed (Windows host required for live collection).")
        return False
    try:
        win32evtlog.EvtQuery(
            CHANNEL,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            "*",
        )
        return True
    except Exception as exc:
        print(f"Sysmon unavailable: {exc}")
        return False


def parse_event_xml(xml_str: str) -> tuple[int, dict]:
    """Parse Sysmon Event XML into (record_id, structured event dict)."""
    root = ET.fromstring(xml_str)
    system = root.find("e:System", NS)

    record_id = int(system.findtext("e:EventRecordID", default="0", namespaces=NS))
    event_id = int(system.findtext("e:EventID", default="0", namespaces=NS))
    computer = system.findtext("e:Computer", default=HOSTNAME, namespaces=NS)

    time_elem = system.find("e:TimeCreated", NS)
    timestamp = time_elem.attrib.get("SystemTime", "") if time_elem is not None else ""

    data = {}
    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for idx, item in enumerate(event_data.findall("e:Data", NS)):
            key = item.attrib.get("Name", f"field_{idx}")
            data[key] = item.text or ""

    return record_id, {
        "record_id": record_id,
        "computer": computer,
        "event_id": event_id,
        "timestamp": timestamp,
        "source": "sysmon",
        "data": data,
    }


def get_latest_record_id() -> int:
    query = win32evtlog.EvtQuery(
        CHANNEL,
        win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
        "*",
    )
    events = win32evtlog.EvtNext(query, 1)
    if not events:
        return 0
    xml_str = win32evtlog.EvtRender(events[0], win32evtlog.EvtRenderEventXml)
    record_id, _ = parse_event_xml(xml_str)
    return record_id


def fetch_new_events(last_record_id: int) -> tuple[int, list[dict]]:
    xpath = f"*[System[(EventRecordID > {last_record_id})]]"
    query = win32evtlog.EvtQuery(
        CHANNEL,
        win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
        xpath,
    )

    handles = win32evtlog.EvtNext(query, BATCH_SIZE)
    if not handles:
        return last_record_id, []

    batch = []
    newest_id = last_record_id
    for handle in handles:
        xml_str = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
        record_id, parsed = parse_event_xml(xml_str)
        batch.append(parsed)
        if record_id > newest_id:
            newest_id = record_id

    return newest_id, batch


def append_raw_jsonl(events: list[dict], output_path: Path = RAW_OUTPUT) -> None:
    """Persist collected events locally for offline process trace analysis."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as f:
        for evt in events:
            f.write(json.dumps(evt) + "\n")


def send_events(session: requests.Session, events: list[dict]) -> bool:
    if not events:
        return True
    try:
        response = session.post(API_URL, json={"events": events}, timeout=10)
        response.raise_for_status()
        return True
    except requests.RequestException as exc:
        print(f"API error: {exc}")
        return False


def collect_events(forward_http: bool = False):
    last_record_id = get_latest_record_id()
    buffer = deque(maxlen=MAX_BUFFER_SIZE)
    session = requests.Session()

    print(f"Collecting Sysmon events from all processes (after record {last_record_id})...")

    try:
        while True:
            last_record_id, new_events = fetch_new_events(last_record_id)
            if new_events:
                append_raw_jsonl(new_events)
                if forward_http:
                    buffer.extend(new_events)

            while forward_http and buffer:
                batch = [buffer.popleft() for _ in range(min(BATCH_SIZE, len(buffer)))]
                if not send_events(session, batch):
                    for event in reversed(batch):
                        buffer.appendleft(event)
                    break

            time.sleep(POLL_INTERVAL)
    finally:
        session.close()


if __name__ == "__main__":
    if check_sysmon():
        collect_events()
    else:
        print("Install Sysmon on a Windows host before starting live collection.")
