"""
tools/detection_store.py — Query layer over the detection content database.

The DB is built by scripts/index_detections.py (run nightly via Airflow).
Schema:
  detections(id, name, source_repo, description, search_spl, data_sources,
             mitre_ids, analytic_story, how_to_implement, known_false_positives,
             macros, datamodels, file_path)
  detections_fts — FTS5 virtual table over (name, description, data_sources,
             mitre_ids, analytic_story)
"""

import json
import os
import sqlite3
from pathlib import Path

DB_PATH = os.environ.get(
    "DETECTIONS_DB",
    str(Path(__file__).parent.parent / "data" / "detections.db"),
)


class DetectionStore:
    def __init__(self):
        self.db_path = DB_PATH

    def _conn(self):
        if not Path(self.db_path).exists():
            raise FileNotFoundError(
                f"Detections DB not found at {self.db_path}. "
                "Run scripts/index_detections.py first."
            )
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------
    def search_detections(self, query: str = "", mitre_id: str = "",
                          data_source: str = "", limit: int = 15) -> list:
        conn = self._conn()
        clauses, params = [], []

        if query:
            # FTS5 match — quote each term to avoid syntax errors on hyphens etc.
            fts_query = " ".join(f'"{t}"' for t in query.split())
            clauses.append(
                "rowid IN (SELECT rowid FROM detections_fts WHERE detections_fts MATCH ?)")
            params.append(fts_query)
        if mitre_id:
            clauses.append("mitre_ids LIKE ?")
            params.append(f"%{mitre_id.upper()}%")
        if data_source:
            clauses.append("data_sources LIKE ?")
            params.append(f"%{data_source}%")

        if not clauses:
            return [{"error": "Provide at least one of: query, mitre_id, data_source"}]

        sql = (
            "SELECT id, name, source_repo, description, data_sources, mitre_ids "
            f"FROM detections WHERE {' AND '.join(clauses)} LIMIT ?"
        )
        params.append(min(int(limit), 50))
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    def get_detection(self, detection_id: str) -> dict:
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM detections WHERE id = ?", (detection_id,)
        ).fetchone()
        conn.close()
        if row is None:
            return {"error": f"No detection with id '{detection_id}'. "
                             "Use search_detections to find valid IDs."}
        d = dict(row)
        # JSON-encoded list columns back to lists for the model
        for col in ("data_sources", "mitre_ids", "macros", "datamodels", "analytic_story"):
            try:
                d[col] = json.loads(d[col]) if d.get(col) else []
            except (json.JSONDecodeError, TypeError):
                pass
        return d

    # ------------------------------------------------------------------
    def list_detections_for_technique(self, mitre_id: str) -> list:
        return self.search_detections(mitre_id=mitre_id, limit=50)
