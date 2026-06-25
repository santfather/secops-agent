from __future__ import annotations

import json

from secops.core.config import DATA_DIR

try:
    from otf_common.panic_wipe import audit_panic_event, secure_delete_glob
except ImportError:
    from datetime import datetime, timezone
    from pathlib import Path

    def secure_delete_glob(root: Path, **kwargs) -> int:  # type: ignore[misc]
        suffixes = kwargs.get("suffixes", (".log", ".tmp", ".json", ".txt"))
        if not root.is_dir():
            return 0
        removed = 0
        for path in root.rglob("*"):
            if path.is_file() and path.suffix in suffixes:
                path.unlink()
                removed += 1
        return removed

    def audit_panic_event(audit_path: Path, *, files_removed: int, source: str = "panic_wipe") -> dict:  # type: ignore[misc]
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).isoformat()
        record = {"event": "PANIC_WIPE", "timestamp": ts, "files_removed": files_removed, "source": source}
        with audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return {"wiped": True, "files_removed": files_removed, "timestamp": ts, "source": source}


LOCAL_ONLY_DISCLAIMER = (
    "Данные обрабатываются только на этом устройстве. "
    "Публичные IOC недостаточны для вывода «устройство чистое». "
    "При высоком риске обратитесь в Amnesty Security Lab или Access Now."
)

MVT_DISCLAIMER = (
    "MVT и публичные индикаторы компрометации не гарантируют отсутствие заражения. "
    "Профессиональная форензика может потребоваться при подозрении на Pegasus/NoviSpy."
)

_log_cache: list[str] = []


def panic_wipe() -> dict:
    """Remove analysis temp files, clear log cache, audit PANIC_WIPE event."""
    global _log_cache
    removed = secure_delete_glob(DATA_DIR)
    _log_cache.clear()
    summary = audit_panic_event(DATA_DIR / "audit.log", files_removed=removed, source="secops")
    return summary


def cache_log_line(line: str) -> None:
    _log_cache.append(line)


def get_log_cache() -> list[str]:
    return list(_log_cache)
