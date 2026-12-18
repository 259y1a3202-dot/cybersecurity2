import json
import os
import threading
from pathlib import Path


class AnalysisStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._firestore = None
        credentials = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
        if credentials:
            try:
                import firebase_admin
                from firebase_admin import credentials as firebase_credentials
                from firebase_admin import firestore

                if not firebase_admin._apps:
                    options = {}
                    project_id = os.getenv("FIREBASE_PROJECT_ID")
                    if project_id:
                        options["projectId"] = project_id
                    firebase_admin.initialize_app(
                        firebase_credentials.Certificate(credentials), options
                    )
                self._firestore = firestore.client().collection("analyses")
            except Exception as exc:
                raise RuntimeError(f"Could not initialize Firestore: {exc}") from exc
        self._path = Path(__file__).parent / "data" / "history.json"

    @property
    def mode(self) -> str:
        return "Firestore" if self._firestore is not None else "Local JSON demo storage"

    def add(self, item: dict) -> dict:
        if self._firestore is not None:
            document = self._firestore.document(item["id"])
            document.set(item)
            return item
        with self._lock:
            records = self._read()
            records.insert(0, item)
            self._write(records[:500])
        return item

    def list(self, limit: int = 100) -> list[dict]:
        if self._firestore is not None:
            docs = self._firestore.order_by("created_at", direction="DESCENDING").limit(limit).stream()
            return [doc.to_dict() for doc in docs]
        with self._lock:
            return self._read()[:limit]

    def _read(self) -> list[dict]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as file:
            return json.load(file)

    def _write(self, records: list[dict]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as file:
            json.dump(records, file, ensure_ascii=False, indent=2)
        temporary.replace(self._path)
