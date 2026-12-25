# SPDX-License-Identifier: Apache-2.0
"""Owner-reviewed v2 chat manager edits. One encrypted generation covers pages and fence."""

from __future__ import annotations

import hmac
import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass

from ..custody import OwnerKeyCustody
from .cas import CasObjectStore, ObjectVersion
from .contracts import MemoryRefused, require_clean_value
from .review import MemoryDeletionFence, compute_next_deletion_fence

_REASONS = {
    "memory.md": "owner_memory",
    "identity.md": "owner_profile",
    "soul.md": "standing_principles",
    "style.md": "standing_style",
}
_OVERRIDES = ("identity.md", "soul.md", "style.md")
_PATH = "core/pages-v1.hce"
_ITEM = "core:pages-v1"
_MARKER = re.compile(r"<!--\s*PAGE\b", re.IGNORECASE)
_FRONT = re.compile(r"\A---[ \t]*\r?\n.*?^(?:---|\.\.\.)[ \t]*(?:\r?\n|\Z)", re.M | re.S)


def _validate(text: str) -> None:
    if not isinstance(text, str) or len(text) > 32_000 or "\x00" in text or _MARKER.search(text):
        raise MemoryRefused("CORE_OVERRIDE_INVALID")
    if "[REDACTED_SECRET]" in text:
        raise MemoryRefused("CORE_REDACTION_INVALID")
    require_clean_value(text)


def _parts(text: str) -> tuple[str, str]:
    """Keep host front matter and an optional original title byte-exact outside model input."""
    front = _FRONT.match(text)
    if not front and text.split("\n", 1)[0].rstrip() == "---":
        raise MemoryRefused("CORE_HEADER_INVALID")
    start = front.end() if front else 0
    title = re.match(r"#(?:[ \t]+[^\n]*)?(?:\n|\Z)", text[start:])
    if title:
        start += title.end()
    return text[:start], text[start:].replace("\r\n", "\n").strip("\n")


def _heading(name: str) -> str:
    return f"<!-- PAGE: {name[:-3]} -->\n# {name}\n"


def _parse(markdown: str) -> dict[str, str]:
    """Accept exactly the manager's four ordered marker/title pairs."""
    if not isinstance(markdown, str):
        raise MemoryRefused("CORE_LAYOUT_INVALID")
    doc = markdown.replace("\r\n", "\n").rstrip("\n") + "\n"
    markers = list(_MARKER.finditer(doc))
    if len(markers) != len(_REASONS) or markers[0].start() != 0:
        raise MemoryRefused("CORE_LAYOUT_INVALID")
    pages = {}
    boundaries = [marker.start() for marker in markers] + [len(doc)]
    for index, name in enumerate(_REASONS):
        block = doc[boundaries[index]:boundaries[index + 1]]
        if not block.startswith(_heading(name)) or not block.endswith("\n"):
            raise MemoryRefused("CORE_LAYOUT_INVALID")
        body = block[len(_heading(name)):].strip("\n")
        pages[name] = body
    return pages


def keep_unplaced_pages(current: str, draft: str, placed: set[str]) -> str:
    """Return the draft with every page that nothing was placed on put back as it was."""
    if not placed:
        return current
    before, after = _parse(current), _parse(draft)
    return "".join(
        _heading(name) + (body + "\n" if body else "")
        for name in _REASONS
        for body in [(after if name[:-3] in placed else before)[name]]
    )


@dataclass(frozen=True)
class CoreChange:
    name: str
    before: str
    after: str
    intent_reason: str


@dataclass(frozen=True)
class CoreProposal:
    version: ObjectVersion
    changes: tuple[CoreChange, ...]
    proposal_id: str


@dataclass(frozen=True)
class CoreSnapshot:
    version: ObjectVersion
    pages: dict[str, str]
    fence: MemoryDeletionFence
    last_applied: str | None

    @property
    def markdown(self) -> str:
        sections = []
        for name in _REASONS:
            _, body = _parts(self.pages.get(name, ""))
            sections.append(_heading(name) + (body + "\n" if body else ""))
        return "".join(sections)


class EncryptedCoreFiles:
    """Only the trusted host can confirm. Model output never supplies authorization."""

    def __init__(self, *, custody: OwnerKeyCustody, store: CasObjectStore) -> None:
        self.custody = custody
        self.store = store

    def snapshot(self) -> CoreSnapshot:
        raw, version = self.store.get_with_generation(_PATH)
        if raw is not None:
            record = json.loads(self.custody.open(
                namespace="memory", item_id=_ITEM, object_path=_PATH, blob=raw
            ))
            fence = MemoryDeletionFence.from_record(record["fence"], owner_id=self.custody.owner_id)
            return CoreSnapshot(version, record["pages"], fence, record["last_applied"])

        # Read pre-migration overrides until the first approved commit takes ownership.
        pages = {}
        for name in _OVERRIDES:
            path = f"core/{name}"
            legacy, _ = self.store.get_with_generation(path)
            if legacy is not None:
                pages[name] = self.custody.open(
                    namespace="memory", item_id=name, object_path=path, blob=legacy
                ).decode("utf-8")
                _validate(pages[name])
        return CoreSnapshot(version, pages, MemoryDeletionFence(self.custody.owner_id), None)

    def tail(self) -> dict[str, str]:
        pages = self.snapshot().pages
        return {name: pages[name] for name in _OVERRIDES if name in pages}

    def fence(self) -> MemoryDeletionFence:
        return self.snapshot().fence

    def _id(self, version: ObjectVersion, changes: tuple[CoreChange, ...]) -> str:
        payload = json.dumps([version.token, [asdict(change) for change in changes]])
        return self.custody.hmac_hex("core-proposal-v1", payload.encode())

    def propose(self, snapshot: CoreSnapshot, markdown: str) -> CoreProposal:
        changes = []
        for name, body in _parse(markdown).items():
            before = snapshot.pages.get(name, "")
            prefix, old_body = _parts(before)
            if body == old_body:
                continue
            if re.search(r"(?m)^[ \t]*(?:#(?:\s|$)|---[ \t]*$)", body):
                raise MemoryRefused("CORE_HEADER_INVALID")
            # Existing topic headings must survive in order. New topics are permitted.
            topics = iter(body.splitlines())
            for line in old_body.splitlines():
                if re.match(r"^#{2,6}[ \t]+", line) and line not in topics:
                    raise MemoryRefused("CORE_TOPIC_INVALID")
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            after = prefix + body
            _validate(after)
            changes.append(CoreChange(name, before, after, _REASONS[name]))
        edits = tuple(changes)
        return CoreProposal(snapshot.version, edits, self._id(snapshot.version, edits))

    def apply(self, proposal: CoreProposal, *, confirm: Callable[[CoreChange], bool]) -> bool:
        if not hmac.compare_digest(proposal.proposal_id, self._id(proposal.version, proposal.changes)):
            raise MemoryRefused("CORE_PROPOSAL_INVALID")
        current = self.snapshot()
        if current.last_applied == proposal.proposal_id or not proposal.changes:
            return False
        if current.version != proposal.version or any(
            current.pages.get(edit.name, "") != edit.before for edit in proposal.changes
        ):
            raise MemoryRefused("CORE_PROPOSAL_CONFLICT")
        return self._commit(current, proposal.changes, confirm, proposal.proposal_id)

    def edit_override(
        self, name: str, content: str, *, confirm: Callable[[str, str, str], bool]
    ) -> None:
        if name not in _OVERRIDES:
            raise MemoryRefused("CORE_OVERRIDE_INVALID")
        _validate(content)
        current = self.snapshot()
        change = CoreChange(name, current.pages.get(name, ""), content, "owner_override")
        self._commit(current, (change,), lambda edit: confirm(edit.name, edit.before, edit.after), None)

    def _commit(
        self, current: CoreSnapshot, edits: tuple[CoreChange, ...],
        confirm: Callable[[CoreChange], bool], proposal_id: str | None,
    ) -> bool:
        pages = current.pages.copy()
        fence = current.fence
        for change in edits:
            pages[change.name] = change.after
            if change.name == "memory.md":
                fence = compute_next_deletion_fence(
                    owner_id=self.custody.owner_id, previous_fence=fence,
                    previous_markdown=change.before, next_markdown=change.after,
                )
        record = {
            "pages": pages, "fence": fence.to_record(), "last_applied": proposal_id,
            "intent_reasons": {edit.name: edit.intent_reason for edit in edits},
        }
        if not callable(confirm) or not all(confirm(edit) is True for edit in edits):
            raise MemoryRefused("CORE_OVERRIDE_NOT_APPROVED")
        if pages == current.pages:
            return False
        sealed = self.custody.seal(
            namespace="memory", item_id=_ITEM, object_path=_PATH, plaintext=json.dumps(record).encode()
        )
        if self.store.put_if_generation(_PATH, sealed, current.version) is None:
            raise MemoryRefused("CORE_OVERRIDE_CONFLICT")
        return True
