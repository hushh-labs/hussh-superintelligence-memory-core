# SPDX-License-Identifier: Apache-2.0
"""Owner CLI Inspector and Conformance Runner for debugging encrypted local memory stores."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .custody import OwnerKeyCustody
from .harness import run_layer1_conformance
from .memory import (
    EncryptedBlobStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    FileSystemCasStore,
)
from .pchp import HashChainedTransparencyLog
from .runtime import DeterministicCiDoubleModel, LmStudioLoopbackModel, PersonalIntelligenceNode


def _keyring_file(store_dir: Path) -> Path:
    return store_dir / "owner_keyring.json"


def _ledger_file(store_dir: Path) -> Path:
    return store_dir / "transparency_log.json"


def cmd_conformance(args: argparse.Namespace) -> int:
    if args.lmstudio_model:
        model = LmStudioLoopbackModel(model_id=args.lmstudio_model, base_url=args.base_url)
    else:
        model = DeterministicCiDoubleModel()
    report = run_layer1_conformance(model=model)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["all_conformance_checks_passed"] else 1


def cmd_demo(args: argparse.Namespace) -> int:
    store_dir = Path(args.store_dir)
    fixture_path = Path(args.fixture)
    profile = json.loads(fixture_path.read_text(encoding="utf-8"))
    owner_id = str(profile["owner_id"])

    custody = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase=args.passphrase)
    cas = FileSystemCasStore(store_dir)
    node = PersonalIntelligenceNode(
        owner_id=owner_id,
        model=DeterministicCiDoubleModel(),
        custody=custody,
        store=cas,
    )

    for blob in profile.get("blobs", []):
        node.ingest_blob_with_claim(
            origin=blob["origin"],
            filename=blob["filename"],
            payload=blob["payload"],
            media_type=blob["media_type"],
            topic_key=blob["topic_key"],
            utterance_summary=blob["utterance_summary"],
            structured_value=blob.get("structured_value"),
            target_domain=blob.get("target_domain"),
            target_item_path=blob.get("target_item_path"),
            observed_at=blob["observed_at"],
        )

    for req in profile.get("pchp_handshakes", []):
        crt, dat, _ = node.data_door.approve_grant(
            requester_id=req["requester_id"],
            scopes=req["approved_scopes"],
            purpose=req["purpose"],
            ttl_seconds=3600,
        )
        node.answer_pchp_request(
            dat_handle=dat,
            requester_id=req["requester_id"],
            requested_scopes=req["requested_scopes"],
            question=req["question"],
            thread_id=req["thread_id"],
            idempotency_key=req["idempotency_key"],
        )
        if req.get("revoke_after"):
            node.data_door.revoke_grant(crt.grant_id, reason="completed_one_shot_verification")

    _keyring_file(store_dir).write_text(
        json.dumps(custody.export_keyring_snapshot(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _ledger_file(store_dir).write_text(
        json.dumps([e.model_dump(mode="json") for e in node.data_door.ledger.entries()], indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"status": "demo_populated", "owner_id": owner_id, "store_dir": str(store_dir)}, indent=2))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    store_dir = Path(args.store_dir)
    snap = json.loads(_keyring_file(store_dir).read_text(encoding="utf-8"))
    owner_id = str(snap["owner_id"])
    seed_custody = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase=args.passphrase)
    custody = OwnerKeyCustody.restore_keyring_snapshot(seed_custody.master_key, snap)
    cas = FileSystemCasStore(store_dir)

    blobs = EncryptedBlobStore(custody=custody, store=cas)
    wiki = EncryptedWikiLibrary(custody=custody, store=cas, blob_store=blobs)
    pkm = EncryptedPkmStore(custody=custody, store=cas)

    raw_keys = cas.list_keys()
    all_hce1 = all((cas.raw_bytes_for_audit(k) or b"").startswith(b"HCE1") for k in raw_keys)

    ledger_entries = []
    chain_ok = True
    chain_err = None
    if _ledger_file(store_dir).exists():
        from .pchp.ledger import TransparencyReceipt

        raw_list = json.loads(_ledger_file(store_dir).read_text(encoding="utf-8"))
        parsed_entries = [TransparencyReceipt.model_validate(x) for x in raw_list]
        log = HashChainedTransparencyLog(custody=custody)
        chain_ok, chain_err = log.verify_chain(parsed_entries)
        ledger_entries = raw_list

    summary: dict[str, Any] = {
        "owner_id": owner_id,
        "disk_ciphertext_audit": {
            "object_count": len(raw_keys),
            "all_envelopes_hce1_encrypted": all_hce1,
        },
        "blobs": [d.model_dump(mode="json") for d in blobs.list_blobs()],
        "wiki_hot_digest": wiki.hot_digest(),
        "pkm_documents": [d.model_dump(mode="json") for d in pkm.list_documents()],
        "pchp_transparency_log": {
            "entry_count": len(ledger_entries),
            "chain_verified": chain_ok,
            "error": chain_err,
        },
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if (all_hce1 and chain_ok) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hussh-memory",
        description="hussh Personal Superintelligence Memory Core CLI & Owner Inspector.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_conf = sub.add_parser("conformance", help="Run Layer-1 conformance and performance checks.")
    p_conf.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID.")
    p_conf.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_conf.set_defaults(func=cmd_conformance)

    p_demo = sub.add_parser("demo", help="Populate a local encrypted store from a synthetic fixture.")
    p_demo.add_argument("--store-dir", default=".local_store/demo_arjun", help="Target encrypted directory.")
    p_demo.add_argument(
        "--fixture",
        default="datasets/public_dev/profile_01_arjun_mehta.json",
        help="Path to synthetic profile JSON.",
    )
    p_demo.add_argument("--passphrase", default="dev-test-seed", help="Local dev seed passphrase.")
    p_demo.set_defaults(func=cmd_demo)

    p_insp = sub.add_parser("inspect", help="Decrypt and inspect an owner's local store + PCHP receipts.")
    p_insp.add_argument("--store-dir", default=".local_store/demo_arjun", help="Encrypted directory to inspect.")
    p_insp.add_argument("--passphrase", default="dev-test-seed", help="Local dev seed passphrase.")
    p_insp.set_defaults(func=cmd_inspect)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
