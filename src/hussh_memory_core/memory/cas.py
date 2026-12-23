# SPDX-License-Identifier: Apache-2.0
"""Generation-checked local Content-Addressed / Object Store ports (in-memory and filesystem)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

ABSENT_VERSION = "ABSENT"


@dataclass(frozen=True)
class ObjectVersion:
    token: str

    @property
    def is_absent(self) -> bool:
        return self.token == ABSENT_VERSION


ABSENT = ObjectVersion(ABSENT_VERSION)


class CasObjectStore(Protocol):
    """Minimal compare-and-swap byte store holding encrypted envelopes only."""

    def get_with_generation(self, path: str) -> tuple[bytes | None, ObjectVersion]: ...
    def put_if_generation(
        self, path: str, payload: bytes, expected: ObjectVersion
    ) -> ObjectVersion | None: ...
    def list_keys(self, prefix: str = "") -> list[str]: ...
    def delete(self, path: str, *, expected: ObjectVersion | None = None) -> bool: ...
    def raw_bytes_for_audit(self, path: str) -> bytes | None: ...


class InMemoryCasStore:
    """Fast deterministic CAS store for unit tests and in-process benchmarks."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[bytes, int]] = {}
        self._next_gen = 1

    def get_with_generation(self, path: str) -> tuple[bytes | None, ObjectVersion]:
        entry = self._objects.get(path)
        if entry is None:
            return None, ABSENT
        payload, gen = entry
        return payload, ObjectVersion(str(gen))

    def put_if_generation(
        self, path: str, payload: bytes, expected: ObjectVersion
    ) -> ObjectVersion | None:
        current = self._objects.get(path)
        if expected.is_absent:
            if current is not None:
                return None
        elif current is None or str(current[1]) != expected.token:
            return None
        gen = self._next_gen
        self._next_gen += 1
        self._objects[path] = (bytes(payload), gen)
        return ObjectVersion(str(gen))

    def list_keys(self, prefix: str = "") -> list[str]:
        return sorted(k for k in self._objects if k.startswith(prefix))

    def delete(self, path: str, *, expected: ObjectVersion | None = None) -> bool:
        if expected is not None and self.get_with_generation(path)[1] != expected:
            return False
        return self._objects.pop(path, None) is not None

    def raw_bytes_for_audit(self, path: str) -> bytes | None:
        entry = self._objects.get(path)
        return entry[0] if entry is not None else None


class FileSystemCasStore:
    """Local directory-backed CAS store persisting encrypted blobs + generation index."""

    def __init__(self, root_dir: Path | str) -> None:
        self.root_dir = Path(root_dir)
        self.objects_dir = self.root_dir / "objects"
        self.meta_path = self.root_dir / "generations.json"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        if not self.meta_path.exists():
            self._write_meta({"next_gen": 1, "generations": {}})

    def _read_meta(self) -> dict[str, object]:
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def _write_meta(self, data: dict[str, object]) -> None:
        tmp = self.meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.meta_path)

    def _resolve_safe(self, path: str) -> Path:
        cleaned = path.strip("/")
        if not cleaned or ".." in cleaned.split("/"):
            raise ValueError(f"Unsafe CAS object path: {path!r}")
        target = (self.objects_dir / cleaned).resolve()
        if not str(target).startswith(str(self.objects_dir.resolve())):
            raise ValueError(f"Path traversal refused: {path!r}")
        return target

    def get_with_generation(self, path: str) -> tuple[bytes | None, ObjectVersion]:
        meta = self._read_meta()
        gens: dict[str, int] = meta["generations"]  # type: ignore[assignment]
        gen = gens.get(path)
        target = self._resolve_safe(path)
        if gen is None or not target.exists():
            return None, ABSENT
        return target.read_bytes(), ObjectVersion(str(gen))

    def put_if_generation(
        self, path: str, payload: bytes, expected: ObjectVersion
    ) -> ObjectVersion | None:
        meta = self._read_meta()
        gens: dict[str, int] = meta["generations"]  # type: ignore[assignment]
        current_gen = gens.get(path)
        if expected.is_absent:
            if current_gen is not None:
                return None
        elif current_gen is None or str(current_gen) != expected.token:
            return None

        next_gen = int(meta["next_gen"])  # type: ignore[arg-type]
        target = self._resolve_safe(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_bytes(bytes(payload))
        tmp.replace(target)

        gens[path] = next_gen
        meta["next_gen"] = next_gen + 1
        self._write_meta(meta)
        return ObjectVersion(str(next_gen))

    def list_keys(self, prefix: str = "") -> list[str]:
        meta = self._read_meta()
        gens: dict[str, int] = meta["generations"]  # type: ignore[assignment]
        return sorted(k for k in gens if k.startswith(prefix))

    def delete(self, path: str, *, expected: ObjectVersion | None = None) -> bool:
        meta = self._read_meta()
        gens: dict[str, int] = meta["generations"]  # type: ignore[assignment]
        if expected is not None and str(gens.get(path)) != expected.token:
            return False
        existed = gens.pop(path, None) is not None
        target = self._resolve_safe(path)
        if target.exists():
            target.unlink()
        if existed:
            self._write_meta(meta)
        return existed

    def raw_bytes_for_audit(self, path: str) -> bytes | None:
        target = self._resolve_safe(path)
        return target.read_bytes() if target.exists() else None
