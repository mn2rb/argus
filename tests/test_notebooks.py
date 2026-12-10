import json
from pathlib import Path

import pytest

NOTEBOOKS = sorted((Path(__file__).resolve().parents[1] / "notebooks").glob("*.ipynb"))


@pytest.mark.parametrize("path", NOTEBOOKS, ids=lambda path: path.name)
def test_saved_notebook_outputs_have_execution_counts(path: Path):
    notebook = json.loads(path.read_text(encoding="utf-8"))
    counts = []
    for index, cell in enumerate(notebook["cells"]):
        if cell.get("cell_type") != "code":
            continue
        count = cell.get("execution_count")
        if count is not None:
            counts.append(count)
        if not cell.get("outputs"):
            continue
        assert count is not None, (
            f"{path.name} cell {index} has saved output but no execution_count; "
            "the output is stale or was edited by hand."
        )
    assert sorted(counts) == list(range(1, len(counts) + 1)), (
        f"{path.name} execution counts are not contiguous; re-run the notebook "
        "top-to-bottom before committing it."
    )
