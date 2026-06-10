"""
scripts/index_detections.py — Parse detection repos into SQLite FTS5.

Usage:
    python scripts/index_detections.py --repo /path/to/security_content \\
                                       --repo /path/to/internal_detections

Point --repo at any clone containing ESCU-style detection YAML (a `detections/`
directory, or YAML files with `name` + `search` keys anywhere in the tree).
Run nightly via Airflow after `git pull` on each repo.
"""

import argparse
import json
import re
import sqlite3
from pathlib import Path

import yaml

DB_PATH = Path(__file__).parent.parent / "data" / "detections.db"

MACRO_RE = re.compile(r"`([a-zA-Z0-9_]+)(\(|\`)")
DATAMODEL_RE = re.compile(r"datamodel\s*=\s*([A-Za-z_.]+)", re.IGNORECASE)


def parse_detection_yaml(path: Path, repo_name: str) -> dict | None:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict) or "search" not in doc or "name" not in doc:
        return None  # not a detection file (could be a story, macro, lookup, etc.)

    spl = doc.get("search", "") or ""
    tags = doc.get("tags", {}) or {}

    mitre = tags.get("mitre_attack_id", []) or []
    if isinstance(mitre, str):
        mitre = [mitre]

    data_sources = doc.get("data_source", []) or tags.get("data_source", []) or []
    if isinstance(data_sources, str):
        data_sources = [data_sources]

    story = tags.get("analytic_story", []) or []
    if isinstance(story, str):
        story = [story]

    return {
        "id": doc.get("id") or f"{repo_name}:{path.stem}",
        "name": doc["name"],
        "source_repo": repo_name,
        "description": doc.get("description", ""),
        "search_spl": spl,
        "data_sources": json.dumps(data_sources),
        "mitre_ids": json.dumps([m.upper() for m in mitre]),
        "analytic_story": json.dumps(story),
        "how_to_implement": doc.get("how_to_implement", ""),
        "known_false_positives": doc.get("known_false_positives", ""),
        "macros": json.dumps(sorted({m[0] for m in MACRO_RE.findall(spl)})),
        "datamodels": json.dumps(sorted(set(DATAMODEL_RE.findall(spl)))),
        "file_path": str(path),
    }


def build_db(repos: list[str]) -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
        DROP TABLE IF EXISTS detections;
        DROP TABLE IF EXISTS detections_fts;
        CREATE TABLE detections (
            rowid INTEGER PRIMARY KEY,
            id TEXT UNIQUE, name TEXT, source_repo TEXT, description TEXT,
            search_spl TEXT, data_sources TEXT, mitre_ids TEXT,
            analytic_story TEXT, how_to_implement TEXT,
            known_false_positives TEXT, macros TEXT, datamodels TEXT,
            file_path TEXT
        );
        CREATE VIRTUAL TABLE detections_fts USING fts5(
            name, description, data_sources, mitre_ids, analytic_story,
            content='detections', content_rowid='rowid'
        );
    """)

    total = 0
    for repo in repos:
        repo_path = Path(repo)
        repo_name = repo_path.name
        for yml in list(repo_path.rglob("*.yml")) + list(repo_path.rglob("*.yaml")):
            d = parse_detection_yaml(yml, repo_name)
            if d is None:
                continue
            conn.execute(
                """INSERT OR REPLACE INTO detections
                   (id, name, source_repo, description, search_spl, data_sources,
                    mitre_ids, analytic_story, how_to_implement,
                    known_false_positives, macros, datamodels, file_path)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (d["id"], d["name"], d["source_repo"], d["description"],
                 d["search_spl"], d["data_sources"], d["mitre_ids"],
                 d["analytic_story"], d["how_to_implement"],
                 d["known_false_positives"], d["macros"], d["datamodels"],
                 d["file_path"]),
            )
            total += 1

    # Populate FTS index from the content table
    conn.execute("INSERT INTO detections_fts(detections_fts) VALUES ('rebuild')")
    conn.commit()
    conn.close()
    print(f"Indexed {total} detections into {DB_PATH}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", action="append", required=True,
                    help="Path to a cloned detection repo (repeatable)")
    args = ap.parse_args()
    build_db(args.repo)
