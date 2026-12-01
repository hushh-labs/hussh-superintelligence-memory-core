# SPDX-License-Identifier: Apache-2.0
"""Fail-closed PCHP scope registry with five sensitivity tiers (pchp/2026-07-12, RFC-002)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..memory.contracts import NON_EXTERNALIZABLE_DOMAINS

ScopeTier = Literal[0, 1, 2, 3, 4]


@dataclass(frozen=True)
class ScopeBinding:
    """Maps a PCHP scope string to a concrete `(domain, item_path)` and optional Wiki `topic_key`."""

    scope: str
    tier: ScopeTier
    domain: str
    item_path: str
    wiki_topic_key: str | None = None
    description: str = ""


DEFAULT_SCOPE_BINDINGS: tuple[ScopeBinding, ...] = (
    ScopeBinding(
        scope="profile.identity.full_name",
        tier=1,
        domain="profile",
        item_path="identity.full_name",
        wiki_topic_key="full_name",
        description="Owner display or legal name",
    ),
    ScopeBinding(
        scope="profile.contact.city",
        tier=2,
        domain="profile",
        item_path="contact.city",
        wiki_topic_key="current_city",
        description="Current city of residence",
    ),
    ScopeBinding(
        scope="story.career.current_employer",
        tier=2,
        domain="career",
        item_path="employment.current_employer",
        wiki_topic_key="current_employer",
        description="Current active employer organization",
    ),
    ScopeBinding(
        scope="story.career.current_role",
        tier=2,
        domain="career",
        item_path="employment.current_role",
        wiki_topic_key="current_role",
        description="Current job title or role",
    ),
    ScopeBinding(
        scope="story.career.start_date",
        tier=3,
        domain="career",
        item_path="employment.start_date",
        wiki_topic_key="employment_start_date",
        description="Start date at current employer",
    ),
    ScopeBinding(
        scope="story.career.history",
        tier=3,
        domain="career",
        item_path="employment.history",
        wiki_topic_key="employment_history",
        description="Structured employment history timeline",
    ),
    ScopeBinding(
        scope="story.education.degree",
        tier=2,
        domain="education",
        item_path="academic.highest_degree",
        wiki_topic_key="highest_degree",
        description="Highest completed or active academic degree",
    ),
    ScopeBinding(
        scope="story.education.graduation_year",
        tier=2,
        domain="education",
        item_path="academic.graduation_year",
        wiki_topic_key="graduation_year",
        description="Expected or completed graduation year",
    ),
    ScopeBinding(
        scope="prefs.dietary.restrictions",
        tier=3,
        domain="prefs",
        item_path="dietary.restrictions",
        wiki_topic_key="dietary_restrictions",
        description="Dietary allergies and restrictions",
    ),
    ScopeBinding(
        scope="prefs.travel.seat",
        tier=2,
        domain="prefs",
        item_path="travel.seat_preference",
        wiki_topic_key="travel_seat_preference",
        description="Preferred airline or train seating",
    ),
    ScopeBinding(
        scope="wants.housing.relocation_budget",
        tier=3,
        domain="wants",
        item_path="housing.relocation_budget",
        wiki_topic_key="relocation_budget",
        description="Target housing or relocation budget",
    ),
)


class PchpScopeRegistry:
    """Fail-closed scope registry: unknown scopes resolve to Tier 4 and release zero fields."""

    def __init__(self, extra_bindings: tuple[ScopeBinding, ...] = ()) -> None:
        self._bindings: dict[str, ScopeBinding] = {}
        for b in (*DEFAULT_SCOPE_BINDINGS, *extra_bindings):
            self.register(b)

    def register(self, binding: ScopeBinding) -> None:
        if binding.domain in NON_EXTERNALIZABLE_DOMAINS:
            raise ValueError(f"Cannot bind PCHP scope {binding.scope!r} to non-externalizable domain {binding.domain!r}")
        if binding.tier not in (0, 1, 2, 3, 4):
            raise ValueError(f"Invalid PCHP tier {binding.tier!r}")
        self._bindings[binding.scope] = binding

    def resolve(self, scopes: list[str] | tuple[str, ...]) -> tuple[list[ScopeBinding], list[str]]:
        """Return `(mapped_bindings, unmapped_scopes)`. Unknown scopes fail closed to Tier 4 (no binding)."""
        mapped: list[ScopeBinding] = []
        unmapped: list[str] = []
        seen: set[str] = set()
        for raw in scopes:
            s = str(raw or "").strip()
            if not s or s in seen:
                continue
            seen.add(s)
            b = self._bindings.get(s)
            if b is None:
                unmapped.append(s)
            else:
                mapped.append(b)
        return mapped, unmapped

    def effective_tier(self, scope: str) -> ScopeTier:
        """Unknown scopes fail closed to Tier 4 (Intimate: named counterparty, time-boxed, revocable)."""
        b = self._bindings.get(scope)
        return b.tier if b is not None else 4

    def list_scopes(self) -> list[ScopeBinding]:
        return [self._bindings[k] for k in sorted(self._bindings)]
