"""Offline checks for this lab's simple, single-selection Wazuh rules."""

from pathlib import Path
from uuid import UUID

try:
    import yaml
except ImportError as exc:
    raise SystemExit("Install the lab dependencies with python3 -m pip install -r analysis/requirements.txt") from exc


ROOT = Path(__file__).resolve().parents[1]
BASE_RULE = ROOT / "lab" / "wazuh" / "rule.yml"
# Only these fields have been transcribed into the public web CSV.
COLUMNS = {
    "event.dataset": "dataset",
    "event.code": "code",
    "event.action": "action",
    "event.outcome": "outcome",
    "source.ip": "source_ip",
    "user.name": "actor",
    "wazuh.agent.name": "agent",
}


def load_rule(path):
    """Reject rules outside the tested subset instead of guessing their meaning."""
    with Path(path).open(encoding="utf-8") as stream:
        rule = yaml.safe_load(stream)
    if not isinstance(rule, dict) or rule.get("enabled", True) is not True:
        raise ValueError(f"{path}: expected an enabled mapping")
    UUID(str(rule.get("id")))
    if rule.get("logsource", {}).get("product") != "soclab-web":
        raise ValueError(f"{path}: unexpected integration")
    detection = rule.get("detection", {})
    if (not isinstance(detection, dict)
            or set(detection) != {"condition", "selection"}
            or detection["condition"] != "selection"):
        raise ValueError(f"{path}: only a single selection is supported")
    selection = detection["selection"]
    if not isinstance(selection, dict) or not selection:
        raise ValueError(f"{path}: empty or unsupported selection")
    for field, value in selection.items():
        if field not in COLUMNS or not isinstance(value, str) or not value or "*" in value or "?" in value:
            raise ValueError(f"{path}: unsupported selection for {field}")
    return rule


def matches(rule, row):
    """Compare literal field values on a normalized lab record, with AND semantics."""
    return all(row.get(COLUMNS[field]) == expected
               for field, expected in rule["detection"]["selection"].items())


def verify_ids(path, rows, expected_ids):
    rule = load_rule(path)
    actual = {row["event_id"] for row in rows if matches(rule, row)}
    if actual != expected_ids:
        raise ValueError(
            f"{Path(path).name}: expected {len(expected_ids)} matches, got {len(actual)}. "
            f"Missing {sorted(expected_ids - actual)}. Extra {sorted(actual - expected_ids)}."
        )
    return actual
