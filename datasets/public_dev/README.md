# Public Development Datasets

[Repository root](../../README.md) · [Documentation hub](../../docs/README.md)

Synthetic fictional profiles supplied for local development, conformance testing, and Track A / Track B benchmarking. No real personal records or credentials appear anywhere in this directory.

## Included fixtures

- `profile_01_arjun_mehta.json`: Exercises unified `files` and `connector:*` blob ingestion (CSV employment table, connector thread text, Markdown note, JSON preferences), employer fact supersession (`Vertex Robotics` superseded by `Nova Labs`), missing-field honesty (`wants.housing.relocation_budget`), multi-turn PCHP counterparty handshakes, and post-completion grant revocation.

## For coding agents

- Keep all inbound external streams (`connector:mail_inbox`, attachments, spreadsheets, notes) modeled uniformly as blob objects (`files` or `connector:<source>`).
- Keep all outbound counterparty disclosures gated through `PchpDataDoor` (`CRT`, `HFG:` capability handle, `SealedEnvelope`, and `HashChainedTransparencyLog`).
- Never commit organizer holdout profiles or `.seal.json` files into `datasets/`.
