import json
from datetime import datetime
from pathlib import Path
from typing import Any

HISTORY_FILE = Path("scan_history.json")


def load_history() -> list[dict[str, Any]]:
    """Load saved scan records from local JSON storage."""
    if not HISTORY_FILE.exists():
        return []
    try:
        content = HISTORY_FILE.read_text(encoding="utf-8").strip()
        if not content:
            return []
        data = json.loads(content)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_scan_record(message_text: str, result: dict[str, Any], save_snippet: bool = True) -> list[dict[str, Any]]:
    """Append a new scan result to local JSON history and return updated list."""
    history = load_history()
    preview = message_text.strip()[:90] + ("..." if len(message_text.strip()) > 90 else "")

    record = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "preview": preview if save_snippet else "[Snippet hidden]",
        "score": result["score"],
        "risk_level": result["risk_level"],
        "indicators": [item["label"] for item in result["findings"]],
    }

    history.insert(0, record)  # Newest first
    HISTORY_FILE.write_text(json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8")
    return history


def clear_history() -> None:
    """Clear stored scan history."""
    if HISTORY_FILE.exists():
        HISTORY_FILE.unlink()


def compute_summary_stats(history: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute basic summary metrics across past scans."""
    total_scans = len(history)
    if total_scans == 0:
        return {
            "total_scans": 0,
            "average_score": 0.0,
            "high_or_very_high": 0,
        }

    total_score = 0
    high_risk_count = 0

    for item in history:
        total_score += int(item.get("score", 0))
        if item.get("risk_level") in ("HIGH RISK", "VERY HIGH RISK"):
            high_risk_count += 1

    average_score = round(total_score / total_scans, 1)
    return {
        "total_scans": total_scans,
        "average_score": average_score,
        "high_or_very_high": high_risk_count,
    }