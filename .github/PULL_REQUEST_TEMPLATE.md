## Summary

<!-- Describe what this pull request changes, which open innovation or maintenance surface it touches, and why. -->

## Verification Checklist

- [ ] Commits are DCO-signed (`git commit -s`) and targeted via pull request to `main` (never pushed directly to `main`).
- [ ] Frozen trust seams (`custody.py`, `memory/`, `pchp/`, `assert_loopback_endpoint`, and `harness/` 16-gate / `VOID` rules) are preserved without weakening.
- [ ] Local CI gates pass:
  - `pytest -q`
  - `python3 scripts/verify_doc_brand.py`
  - `hussh-memory conformance`
  - `hussh-memory agents-bench`
- [ ] Live LM Studio check completed when changing runtime, prompt, or schema code (note model ID below, or mark N/A).
- [ ] Zero organizer holdout files, `.seal.json` files, raw credentials, or em/en dashes introduced.
