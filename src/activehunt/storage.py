"""Persistence for collections and findings."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .errors import CollectionError
from .models import Collection


def save_collection(collection: Collection, out_dir: str | Path) -> Path:
    """Write collection.json and human-readable raw/*.json files."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    collection_path = out / "collection.json"
    collection_path.write_text(
        json.dumps(collection.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    raw_dir = out / "raw"
    raw_dir.mkdir(exist_ok=True)
    raw: dict[str, Any] = {
        "domain": collection.domain,
        "users": collection.users,
        "groups": collection.groups,
        "computers": collection.computers,
        "ous": collection.ous,
        "gpos": collection.gpos,
        "containers": collection.containers,
        "sessions": collection.sessions,
        "local_admins": collection.local_admins,
    }
    for name, value in raw.items():
        payload = [asdict(item) for item in value] if isinstance(value, list) else asdict(value)
        (raw_dir / f"{name}.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return collection_path


def load_collection(path: str | Path) -> Collection:
    """Load a collection from collection.json or the directory that holds it."""
    source = Path(path)
    if source.is_dir():
        source = source / "collection.json"
    if not source.is_file():
        raise CollectionError(f"collection file not found: {source}")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CollectionError(f"could not read collection {source}: {exc}") from exc
    if not isinstance(data, dict) or ("users" not in data and "domain" not in data):
        raise CollectionError(f"{source} does not look like an ActiveHunt collection")
    return Collection.from_dict(data)


def save_findings(findings: Any, out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "findings.json"
    payload = findings.to_dict() if hasattr(findings, "to_dict") else findings
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
