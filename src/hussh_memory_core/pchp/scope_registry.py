# SPDX-License-Identifier: Apache-2.0
"""Fail-closed PCHP scope registry (pchp/2026-07-12, RFC-002) and Reserved PKM Branch Registry (v1)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from ..memory.contracts import NON_EXTERNALIZABLE_DOMAINS, MemoryRefused, validate_domain, validate_item_path

ScopeTier = Literal[0, 1, 2, 3, 4]
WriterClass = Literal["feature", "memory_agent", "migration"]
ReservedRefusalReason = Literal[
    "writer_unknown",
    "memory_agent",
    "writer_not_listed",
    "auto_save_mode",
    "capability_missing",
]
EnforcementMode = Literal["shadow", "enforce"]
MemoryScreenPolicy = Literal["read_only_reserved", "editable"]

RESERVED_BRANCH_REGISTRY_VERSION = 1
RESERVED_BRANCH_ENFORCEMENT_MODE: EnforcementMode = "enforce"
RESERVED_MEMORY_SCREEN_POLICY: MemoryScreenPolicy = "read_only_reserved"
RESERVED_MIN_CLIENT_VERSION = "2.0.0"
WILDCARD_BRANCH = "*"

AUTO_SAVE_AUTHORIZATION_MODES: frozenset[str] = frozenset(
    {"owner_auto_save_policy", "product_default_auto_save_policy"}
)
REFUSAL_CODE_FORBIDDEN = "PKM_RESERVED_BRANCH_WRITER_FORBIDDEN"
REFUSAL_CODE_WRITER_UNKNOWN = "PKM_WRITER_UNKNOWN"


@dataclass(frozen=True)
class ReservedWriterSpec:
    """Catalogued PKM writer entry synced from `contracts/pkm/reserved-branches.v1.json`."""

    writer_id: str
    feature: str
    writer_class: WriterClass
    surfaces: tuple[str, ...] = ()
    authorization_modes: tuple[str, ...] = ()
    requires_capability: str | None = None


@dataclass(frozen=True)
class ReservedBranchRule:
    """Feature-owned PKM branch rule preventing memory agents from overwriting specialist branches."""

    domain: str
    branch_prefix: str
    owner_feature: str
    writer_ids: frozenset[str]
    except_prefixes: tuple[str, ...] = ()
    agent_memory_sibling: str | None = None
    shareable: Literal["never", "policy", "per_item_grant"] = "never"
    send_to_model: Literal["never", "label_only", "owner_turn_allowlist", "full"] = "never"
    offer_route_pattern: str | None = None


@dataclass(frozen=True)
class ReservedWriteRefusal:
    """Structured refusal when a writer attempts an unauthorized mutation of a reserved PKM branch."""

    domain: str
    branch: str
    writer_id: str
    reason: ReservedRefusalReason
    code: str


DEFAULT_RESERVED_WRITERS: tuple[ReservedWriterSpec, ...] = (
    # Living memory projection
    ReservedWriterSpec(
        "one_living_memory_source_projection",
        "living_memory",
        "feature",
        ("web",),
        ("owner_source_projection",),
    ),
    # Settings & private agent preferences (synced Dec 2026: `one_agent_display_name`)
    ReservedWriterSpec(
        "one_chat_onboarding",
        "settings",
        "feature",
        ("chat",),
        ("owner_confirmed",),
    ),
    ReservedWriterSpec(
        "one_agent_display_name",
        "settings",
        "feature",
        ("chat", "web"),
        ("owner_confirmed",),
    ),
    ReservedWriterSpec(
        "one_chat_preferred_name",
        "settings",
        "feature",
        ("chat",),
        ("owner_confirmed",),
    ),
    ReservedWriterSpec(
        "one_settings_communication_preferences",
        "settings",
        "feature",
        ("web",),
        ("owner_confirmed",),
    ),
    # Wallet writers (synced Dec 2026: `messages_wallet_add`, `messages_wallet_allow_sharing`)
    ReservedWriterSpec("one_wallet_add", "wallet", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("one_wallet_artwork_change", "wallet", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("one_wallet_remove", "wallet", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("one_wallet_share_card", "wallet", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("agent_chat_wallet_add", "wallet", "feature", ("chat",), ("owner_confirmed",)),
    ReservedWriterSpec("messages_wallet_add", "wallet", "feature", ("chat",), ("owner_confirmed",)),
    ReservedWriterSpec("messages_wallet_allow_sharing", "wallet", "feature", ("chat",), ("owner_confirmed",)),
    # Finance owner-confirmed specialist writers
    ReservedWriterSpec(
        "portfolio_source_change", "finance", "feature", ("web", "ios", "android"), ("owner_confirmed",)
    ),
    ReservedWriterSpec(
        "portfolio_statement_change", "finance", "feature", ("web", "ios", "android"), ("owner_confirmed",)
    ),
    ReservedWriterSpec(
        "portfolio_statement_delete", "finance", "feature", ("web", "ios", "android"), ("owner_confirmed",)
    ),
    ReservedWriterSpec("one_chat_portfolio_import", "finance", "feature", ("chat",), ("owner_confirmed",)),
    ReservedWriterSpec("one_setup_finance_finalize", "finance", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("profile_financial_context_save", "finance", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("profile_financial_context_delete", "finance", "feature", ("web",), ("owner_confirmed",)),
    # Identity / KYC verification writers
    ReservedWriterSpec("kyc_identity_onboarding", "kyc", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec(
        "agent_chat_kyc_owner_confirmed",
        "kyc",
        "feature",
        ("chat",),
        ("owner_confirmed",),
        requires_capability="information_request_id",
    ),
    ReservedWriterSpec("kyc_identity_document_file", "kyc", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("kyc_workflow_owner_action", "kyc", "feature", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("kyc_connector_owner_setup", "kyc", "feature", ("web",), ("owner_confirmed",)),
    # Secrets & runtime credentials
    ReservedWriterSpec("secrets_vault", "secrets", "feature", ("chat", "web", "ios", "android"), ("owner_confirmed",)),
    ReservedWriterSpec("secrets_vault_remove", "secrets", "feature", ("web", "ios", "android"), ("owner_confirmed",)),
    ReservedWriterSpec(
        "runtime_secret_save_button", "runtime_credentials", "feature", ("web",), ("owner_confirmed",)
    ),
    ReservedWriterSpec(
        "runtime_secret_delete_button", "runtime_credentials", "feature", ("web",), ("owner_confirmed",)
    ),
    ReservedWriterSpec(
        "runtime_credential_mode_toggle", "runtime_credentials", "feature", ("web",), ("owner_confirmed",)
    ),
    # Unattributed fallback writer (listed on no reserved rule)
    ReservedWriterSpec(
        "owner_confirmed_write",
        "unattributed",
        "feature",
        ("chat", "voice", "web", "ios", "android", "import"),
        ("owner_confirmed",),
    ),
    # Memory agents (never permitted to overwrite reserved branches directly)
    ReservedWriterSpec("pkm_structure_agent", "memory", "memory_agent", (), ()),
    ReservedWriterSpec("agent_chat_owner_request", "memory", "memory_agent", ("chat",), ("owner_confirmed",)),
    ReservedWriterSpec("agent_chat_owner_confirmed_card", "memory", "memory_agent", ("chat",), ("owner_confirmed",)),
    ReservedWriterSpec(
        "agent_chat_product_default_auto_save",
        "memory",
        "memory_agent",
        ("chat",),
        ("product_default_auto_save_policy",),
    ),
    ReservedWriterSpec(
        "app_activity_product_default_auto_save",
        "memory",
        "memory_agent",
        ("web",),
        ("product_default_auto_save_policy",),
    ),
    ReservedWriterSpec(
        "one_wiki_opt_in_auto_save",
        "one_wiki",
        "memory_agent",
        ("chat", "web"),
        ("owner_auto_save_policy",),
    ),
    ReservedWriterSpec("one_wiki_candidate_confirm", "one_wiki", "memory_agent", ("web",), ("owner_confirmed",)),
    ReservedWriterSpec("one_wiki_claim_forget", "one_wiki", "feature", ("web",), ("owner_confirmed",)),
    # Migration orchestrator (authorized via upgrade claim)
    ReservedWriterSpec(
        "pkm_upgrade_orchestrator", "pkm_upgrade", "migration", ("system_upgrade",), ("upgrade_claim",)
    ),
)

DEFAULT_RESERVED_BRANCH_RULES: tuple[ReservedBranchRule, ...] = (
    ReservedBranchRule(
        domain="one_living_sources",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="living_memory",
        writer_ids=frozenset({"one_living_memory_source_projection"}),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="owner_turn_allowlist",
    ),
    ReservedBranchRule(
        domain="financial",
        branch_prefix=WILDCARD_BRANCH,
        except_prefixes=("agent_memory",),
        owner_feature="finance",
        writer_ids=frozenset(
            {
                "portfolio_source_change",
                "portfolio_statement_change",
                "portfolio_statement_delete",
                "one_chat_portfolio_import",
                "one_setup_finance_finalize",
                "profile_financial_context_save",
                "profile_financial_context_delete",
            }
        ),
        agent_memory_sibling="financial.agent_memory",
        shareable="policy",
        send_to_model="full",
        offer_route_pattern="/one/finance?tab=portfolio",
    ),
    ReservedBranchRule(
        domain="identity",
        branch_prefix="identity_profile",
        owner_feature="kyc",
        writer_ids=frozenset({"kyc_identity_onboarding", "agent_chat_kyc_owner_confirmed"}),
        agent_memory_sibling="identity.agent_memory",
        shareable="policy",
        send_to_model="full",
    ),
    ReservedBranchRule(
        domain="identity",
        branch_prefix="identity_documents",
        owner_feature="kyc",
        writer_ids=frozenset({"agent_chat_kyc_owner_confirmed", "kyc_identity_document_file"}),
        agent_memory_sibling="identity.agent_memory",
        shareable="policy",
        send_to_model="label_only",
    ),
    ReservedBranchRule(
        domain="identity",
        branch_prefix="_private_agent_preferences",
        owner_feature="settings",
        writer_ids=frozenset({"one_agent_display_name"}),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="identity",
        branch_prefix="communication_preferences",
        owner_feature="settings",
        writer_ids=frozenset(
            {"one_chat_onboarding", "one_chat_preferred_name", "one_settings_communication_preferences"}
        ),
        agent_memory_sibling="identity.agent_memory",
        shareable="policy",
        send_to_model="full",
        offer_route_pattern="/one/profile/preferences",
    ),
    ReservedBranchRule(
        domain="professional",
        branch_prefix="profile",
        owner_feature="kyc",
        writer_ids=frozenset({"agent_chat_kyc_owner_confirmed"}),
        agent_memory_sibling="professional.agent_memory",
        shareable="policy",
        send_to_model="full",
    ),
    ReservedBranchRule(
        domain="wallet",
        branch_prefix="artwork",
        owner_feature="wallet",
        writer_ids=frozenset({"one_wallet_add", "one_wallet_remove", "one_wallet_artwork_change"}),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
        offer_route_pattern="/one/wallet",
    ),
    ReservedBranchRule(
        domain="wallet",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="wallet",
        writer_ids=frozenset(
            {
                "one_wallet_add",
                "one_wallet_remove",
                "one_wallet_share_card",
                "agent_chat_wallet_add",
                "messages_wallet_add",
                "messages_wallet_allow_sharing",
                "one_wallet_artwork_change",
            }
        ),
        agent_memory_sibling="financial.agent_memory",
        shareable="policy",
        send_to_model="label_only",
        offer_route_pattern="/one/wallet",
    ),
    ReservedBranchRule(
        domain="secrets",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="secrets",
        writer_ids=frozenset({"secrets_vault", "secrets_vault_remove"}),
        agent_memory_sibling=None,
        shareable="per_item_grant",
        send_to_model="label_only",
    ),
    ReservedBranchRule(
        domain="kyc",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="kyc",
        writer_ids=frozenset(),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="kyc_connector",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="kyc",
        writer_ids=frozenset({"kyc_connector_owner_setup"}),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="kyc_workflow",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="kyc",
        writer_ids=frozenset({"kyc_workflow_owner_action"}),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="runtime_secrets",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="runtime_credentials",
        writer_ids=frozenset(
            {"runtime_secret_save_button", "runtime_secret_delete_button", "runtime_credential_mode_toggle"}
        ),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="source_library",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="source_library",
        writer_ids=frozenset(),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
    ReservedBranchRule(
        domain="one_wiki",
        branch_prefix=WILDCARD_BRANCH,
        owner_feature="one_wiki",
        writer_ids=frozenset(),
        agent_memory_sibling=None,
        shareable="never",
        send_to_model="never",
    ),
)


def _normalize_branch_path(path: str | None) -> str:
    segments = [seg.strip().lower() for seg in str(path or "").split(".")]
    return ".".join(seg for seg in segments if seg)


def _is_at_or_below(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + ".")


@dataclass(frozen=True)
class HostWriter:
    """Authority supplied by the trusted host only, never decoded from model output."""

    writer_id: str
    authorization_mode: str
    capabilities: frozenset[str] = frozenset()


MEMORY_WRITER = HostWriter("pkm_structure_agent", "")
OWNER_WRITER = HostWriter("owner_confirmed_write", "owner_confirmed")


class ReservedBranchRegistry:
    """Enforces PKM reserved-branch writer ownership and memory-agent rerouting (`reserved-branches.v1`)."""

    def __init__(
        self,
        *,
        rules: tuple[ReservedBranchRule, ...] = DEFAULT_RESERVED_BRANCH_RULES,
        writers: tuple[ReservedWriterSpec, ...] = DEFAULT_RESERVED_WRITERS,
    ) -> None:
        self._rules = rules
        self._writers: dict[str, ReservedWriterSpec] = {w.writer_id: w for w in writers}

    @property
    def version(self) -> int:
        return RESERVED_BRANCH_REGISTRY_VERSION

    @property
    def enforcement(self) -> EnforcementMode:
        return RESERVED_BRANCH_ENFORCEMENT_MODE

    @property
    def memory_screen_policy(self) -> MemoryScreenPolicy:
        return RESERVED_MEMORY_SCREEN_POLICY

    @property
    def min_client_version(self) -> str:
        return RESERVED_MIN_CLIENT_VERSION

    def writer(self, writer_id: str | None) -> ReservedWriterSpec | None:
        return self._writers.get(str(writer_id or "").strip().lower())

    def rule_for(self, domain: str | None, path: str | None) -> ReservedBranchRule | None:
        canonical_domain = str(domain or "").strip().lower()
        normalized = _normalize_branch_path(path)
        for rule in self._rules:
            if rule.domain != canonical_domain:
                continue
            if any(_is_at_or_below(normalized, exc) for exc in rule.except_prefixes):
                continue
            if rule.branch_prefix == WILDCARD_BRANCH:
                return rule
            if normalized and _is_at_or_below(normalized, rule.branch_prefix):
                return rule
        return None

    def is_reserved(self, domain: str | None, path: str | None) -> bool:
        return self.rule_for(domain, path) is not None

    def sibling_for(self, domain: str | None, path: str | None) -> tuple[ReservedBranchRule, str, str] | None:
        """Return `(rule, sibling_domain, sibling_branch)` for rerouting chat facts away from reserved branches."""
        rule = self.rule_for(domain, path)
        if rule is None or not rule.agent_memory_sibling:
            return None
        sibling_domain, _, sibling_branch = rule.agent_memory_sibling.partition(".")
        if not sibling_domain or not sibling_branch:
            return None
        return rule, sibling_domain, sibling_branch

    def require_write(self, domain: str, path: str, writer: HostWriter) -> ReservedWriterSpec:
        """Apply the catalog even to direct store writes and deletions."""
        spec = self.writer(writer.writer_id)
        if spec is None:
            raise MemoryRefused(REFUSAL_CODE_WRITER_UNKNOWN)
        if spec.authorization_modes and writer.authorization_mode not in spec.authorization_modes:
            raise MemoryRefused(REFUSAL_CODE_FORBIDDEN, "Invalid writer authorization mode")
        denied = self.evaluate_write(
            domain=domain, paths=(path,), writer_id=spec.writer_id,
            authorization_mode=writer.authorization_mode, capabilities=writer.capabilities,
        )
        if denied:
            raise MemoryRefused(denied[0].code, denied[0].reason)
        return spec

    def evaluate_write(
        self,
        *,
        domain: str | None,
        paths: Iterable[str | None],
        writer_id: str | None,
        authorization_mode: str | None = None,
        capabilities: Iterable[str] = (),
    ) -> list[ReservedWriteRefusal]:
        """Return every reserved-branch refusal for a write; empty list means authorized."""
        canonical_domain = str(domain or "").strip().lower()
        normalized_writer = str(writer_id or "").strip().lower()
        catalogued = self.writer(normalized_writer)
        if catalogued is not None and catalogued.writer_class == "migration":
            return []

        mode = str(authorization_mode or "").strip().lower()
        held = {str(cap).strip().lower() for cap in capabilities}
        refusals: dict[tuple[str, str], ReservedWriteRefusal] = {}
        for raw_path in paths:
            normalized = _normalize_branch_path(raw_path)
            rule = self.rule_for(canonical_domain, normalized)
            if rule is None:
                continue
            if catalogued is None:
                reason: ReservedRefusalReason = "writer_unknown"
            elif catalogued.writer_class == "memory_agent":
                reason = "memory_agent"
            elif normalized_writer not in rule.writer_ids:
                reason = "writer_not_listed"
            elif mode in AUTO_SAVE_AUTHORIZATION_MODES:
                reason = "auto_save_mode"
            elif catalogued.requires_capability and catalogued.requires_capability not in held:
                reason = "capability_missing"
            else:
                continue
            branch = (
                rule.branch_prefix
                if rule.branch_prefix != WILDCARD_BRANCH
                else (normalized.split(".", 1)[0] or WILDCARD_BRANCH)
            )
            code = REFUSAL_CODE_WRITER_UNKNOWN if reason == "writer_unknown" else REFUSAL_CODE_FORBIDDEN
            refusals.setdefault(
                (branch, reason),
                ReservedWriteRefusal(
                    domain=canonical_domain,
                    branch=branch,
                    writer_id=normalized_writer,
                    reason=reason,
                    code=code,
                ),
            )
        return list(refusals.values())

    def reserved_pairs_for_prompt(self) -> tuple[tuple[str, str], ...]:
        """Return `(reserved_branch, agent_memory_sibling)` pairs exposed to `agent_pkm_structure`.

        Internal `_`-prefixed non-shareable branches (such as `identity._private_agent_preferences`)
        are intentionally omitted from model prompts while still enforced on writes.
        """
        pairs: list[tuple[str, str]] = []
        for rule in self._rules:
            if (
                rule.branch_prefix.startswith("_")
                and rule.shareable == "never"
                and rule.send_to_model == "never"
                and rule.agent_memory_sibling is None
            ):
                continue
            if not rule.agent_memory_sibling:
                continue
            branch = (
                f"{rule.domain}.*" if rule.branch_prefix == WILDCARD_BRANCH else f"{rule.domain}.{rule.branch_prefix}"
            )
            pairs.append((branch, rule.agent_memory_sibling))
        return tuple(pairs)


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

    def __init__(
        self,
        extra_bindings: tuple[ScopeBinding, ...] = (),
        reserved_branches: ReservedBranchRegistry | None = None,
    ) -> None:
        self.reserved_branches = reserved_branches or ReservedBranchRegistry()
        self._bindings: dict[str, ScopeBinding] = {}
        for b in (*DEFAULT_SCOPE_BINDINGS, *extra_bindings):
            self.register(b)

    def register(self, binding: ScopeBinding) -> None:
        if (binding.domain != validate_domain(binding.domain, allow_internal=True)
                or binding.item_path != validate_item_path(binding.item_path)):
            raise ValueError("Scope targets must be canonical")
        if binding.domain in NON_EXTERNALIZABLE_DOMAINS:
            raise ValueError(f"Cannot bind PCHP scope {binding.scope!r} to non-externalizable domain {binding.domain!r}")
        reserved_rule = self.reserved_branches.rule_for(binding.domain, binding.item_path)
        if reserved_rule is not None and reserved_rule.shareable == "never":
            raise ValueError(
                f"Cannot bind PCHP scope {binding.scope!r} to non-shareable reserved branch "
                f"{binding.domain}.{binding.item_path}"
            )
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
