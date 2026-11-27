import json
from pathlib import Path
from typing import Any
import numpy as np

from evaluation.compare_models import train_and_compare
from preprocessing.event_parser import empty_normalized_event, load_cape_dataset
from preprocessing.process_grouper import ProcessInstance, group_events_by_process

BENIGN_PATH = Path("data/benign/benign_baseline.jsonl")

BENIGN_PROFILES = [
    ("explorer.exe", "C:\\Windows\\explorer.exe", "userinit.exe", 800, "Medium", [
        "ProcessCreate", "ImageLoad", "ImageLoad", "RegistryRead", "RegistryRead",
        "FileRead", "FileRead", "RegistryRead", "ImageLoad", "FileRead",
    ]),
    ("chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "explorer.exe", 1200, "Medium", [
        "ProcessCreate", "ImageLoad", "ImageLoad", "RegistryRead", "FileRead",
        "NetworkConnect", "DnsQuery", "NetworkConnect", "FileWrite", "FileRead",
    ]),
    ("svchost.exe", "C:\\Windows\\System32\\svchost.exe", "services.exe", 640, "System", [
        "ProcessCreate", "ImageLoad", "RegistryRead", "RegistryRead", "RegistryRead",
        "FileRead", "NetworkConnect", "RegistryRead", "FileRead",
    ]),
    ("SearchIndexer.exe", "C:\\Windows\\System32\\SearchIndexer.exe", "services.exe", 640, "System", [
        "ProcessCreate", "ImageLoad", "RegistryRead", "FileRead", "FileRead",
        "FileWrite", "FileRead", "RegistryRead", "FileRead",
    ]),
    ("notepad.exe", "C:\\Windows\\System32\\notepad.exe", "explorer.exe", 1200, "Medium", [
        "ProcessCreate", "ImageLoad", "RegistryRead", "FileRead", "FileCreate",
        "FileWrite", "RegistryRead",
    ]),
    ("RuntimeBroker.exe", "C:\\Windows\\System32\\RuntimeBroker.exe", "svchost.exe", 920, "Medium", [
        "ProcessCreate", "ImageLoad", "RegistryRead", "RegistryRead", "FileRead",
        "RegistryRead",
    ]),
]


def ensure_benign_baseline(output_path: Path = BENIGN_PATH, n_sessions: int = 12) -> list[dict[str, Any]]:
    """Load existing benign normalized events or generate a deterministic Windows baseline."""
    if output_path.exists() and output_path.stat().st_size > 0:
        records = []
        with output_path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
        return records

    rng = np.random.default_rng(42)
    records: list[dict[str, Any]] = []
    output_path.parent.mkdir(parents=True, exist_ok=True)

    for session_idx in range(n_sessions):
        session_id = f"benign_session_{session_idx:02d}"
        for prof_idx, (pname, ppath, parent_name, parent_pid, integrity, base_seq) in enumerate(BENIGN_PROFILES):
            pid = 2000 + session_idx * 100 + prof_idx * 10
            start_time = f"2026-11-27T10:{session_idx:02d}:00.000Z"

            seq = list(base_seq)
            extra = rng.choice(["ImageLoad", "RegistryRead", "FileRead"], size=int(rng.integers(3, 12)))
            seq.extend(extra.tolist())

            for step_idx, etype in enumerate(seq):
                evt = empty_normalized_event()
                evt.update({
                    "session_id": session_id,
                    "timestamp": f"2026-11-27T10:{session_idx:02d}:{step_idx:02d}.000Z",
                    "event_id": step_idx + 1,
                    "event_type": etype,
                    "source_pid": pid,
                    "process_start_time": start_time,
                    "process_name": pname,
                    "process_path": ppath,
                    "parent_pid": parent_pid,
                    "parent_name": parent_name,
                    "integrity_level": integrity,
                    "file_path": f"C:\\Users\\user\\AppData\\Local\\{pname}\\cache_{step_idx % 3}.dat" if "File" in etype else None,
                    "registry_key": f"HKCU\\Software\\{pname}\\Config" if "Registry" in etype else None,
                    "destination_ip": "203.0.113.10" if etype in ("NetworkConnect", "DnsQuery") else None,
                    "destination_port": 443 if etype == "NetworkConnect" else None,
                    "label": "benign",
                    "family": "Benign",
                })
                records.append(evt)

    with output_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")

    return records


def split_benign_by_session(
    instances: list[ProcessInstance],
) -> tuple[list[ProcessInstance], list[ProcessInstance], list[ProcessInstance]]:
    """Split benign process executions by collection session into Train (60%), Val (20%), Test (20%)."""
    sessions = sorted({inst.session_id for inst in instances})
    n = len(sessions)
    n_train = max(1, int(0.6 * n))
    n_val = max(1, int(0.2 * n))

    train_s = set(sessions[:n_train])
    val_s = set(sessions[n_train : n_train + n_val])

    train = [i for i in instances if i.session_id in train_s]
    val = [i for i in instances if i.session_id in val_s]
    test = [i for i in instances if i.session_id not in train_s and i.session_id not in val_s]
    return train, val, test


def main() -> None:
    benign_events = ensure_benign_baseline()
    benign_instances = group_events_by_process(benign_events)
    benign_train, benign_val, benign_test = split_benign_by_session(benign_instances)

    malware_events = load_cape_dataset("dataset")
    malware_instances = group_events_by_process(malware_events)

    test_instances = benign_test + malware_instances
    report = train_and_compare(benign_train, benign_val, test_instances)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
