# SPDX-License-Identifier: Apache-2.0
"""Automated CI verifier for hussh brand spelling, hussh.si links, information vocabulary, and 2x Retina assets."""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

ACTIVE_DOC_FILES: tuple[str, ...] = (
    "README.md",
    "AGENTS.md",
    "llms.txt",
    "datasets/public_dev/README.md",
    ".agents/README.md",
)
ACTIVE_DOC_DIRS: tuple[str, ...] = (
    "docs",
    ".agents/subagents",
)

# Forbidden standalone human-prose `data` usages (preserves `database`, `metadata`, `datasets`, `dataset`, code spans)
FORBIDDEN_DATA_PROSE_RE = re.compile(
    r"\b(?:personal\s+data(?:\s+agent)?|your\s+data|owner\s+data|user\s+data|private\s+data|"
    r"vault\s+data|member\s+data|data\s+door|data\s+access\s+token|data\s+encryption\s+key|data)\b",
    re.IGNORECASE,
)

# Standalone capitalized/misspelled brand prose (outside immutable URLs, code spans, or legal/repo identifiers)
STRAY_BRAND_RE = re.compile(r"\b(?:Hushh|Hussh|HUSSH)\b")
FORBIDDEN_SLANG_RE = re.compile(r"\b(?:zero[- ]bloat|no[- ]bloat|chat\s+toy|ai\s+slop)\b", re.IGNORECASE)
LEGACY_AI_BRAND_URL_RE = re.compile(r"https?://(?:www\.|one\.|wiki\.|api\.|mcp\.)?hushh\.ai\b", re.IGNORECASE)
LEGACY_HUSH_AI_URL_RE = re.compile(r"https?://(?:www\.|one\.|wiki\.|api\.|mcp\.)?hussh\.ai\b", re.IGNORECASE)

ALLOWED_BRAND_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Hushh Technologies Corporation"),
    re.compile(r"HushOne,\s*Inc\."),
)


def strip_markdown_code(source: str) -> str:
    """Remove fenced code blocks, inline code spans, and YAML/JSON frontmatter."""
    cleaned = re.sub(r"^---\n[\s\S]*?\n---\n", "", source, count=1)
    cleaned = re.sub(r"```[\s\S]*?```", "", cleaned)
    cleaned = re.sub(r"`[^`\n]+`", "", cleaned)
    return cleaned


def strip_links_and_urls(line: str) -> str:
    """Strip Markdown link URLs and bare http(s) URLs so repo slugs like hushh-labs/hushh-research pass."""
    out = re.sub(r"\]\([^)\n]+\)", "]()", line)
    out = re.sub(r'href="[^"]+"', 'href=""', out)
    out = re.sub(r'(?:src|srcset)="[^"]+"', 'src=""', out)
    out = re.sub(r"https?://[^\s)\]>\"']+", "", out)
    return out


def read_png_dimensions(png_path: Path) -> tuple[int, int]:
    """Read (width, height) directly from the PNG IHDR chunk without extra dependencies."""
    header = png_path.read_bytes()[:24]
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header: {png_path}")
    width, height = struct.unpack(">II", header[16:24])
    return width, height


def has_crushed_horizontal_mermaid(markdown: str) -> bool:
    """Reject wide multi-subgraph flowchart LR / graph LR blocks that crush legibility on desktop and mobile."""
    for block in re.findall(r"```mermaid\s*([\s\S]*?)```", markdown):
        first_line = next((ln.strip() for ln in block.splitlines() if ln.strip()), "")
        if re.match(r"^(?:flowchart|graph)\s+LR\b", first_line, re.IGNORECASE):
            if len(re.findall(r"^\s*subgraph\b", block, re.MULTILINE)) >= 3:
                return True
    return False


def self_test() -> list[str]:
    """Prove every rule catches real regressions and allows immutable technical identifiers."""
    problems: list[str] = []

    must_fail_data = [
        "hussh is your Personal Data Agent.",
        "Encrypt personal data on the owner device.",
        "Cross the PCHP Data Door to share owner data.",
        "Shred the Data Encryption Key immediately.",
        "Issue a Data Access Token for the requester.",
    ]
    must_pass_data = [
        "hussh is your Personal Information Agent.",
        "Cross the PCHP Information Door (`PchpDataDoor`) to share owner information.",
        "Encrypted SQLite database metadata and synthetic datasets stay separate.",
        "See `data_door.py` and [the guide](https://github.com/hushh-labs/hushh-research).",
    ]
    for sample in must_fail_data:
        if not FORBIDDEN_DATA_PROSE_RE.search(strip_links_and_urls(strip_markdown_code(sample))):
            problems.append(f"self-test failed to flag forbidden data prose: {sample!r}")
    for sample in must_pass_data:
        if FORBIDDEN_DATA_PROSE_RE.search(strip_links_and_urls(strip_markdown_code(sample))):
            problems.append(f"self-test wrongly flagged valid prose: {sample!r}")

    must_fail_brand = [
        "Welcome to Hushh Memory Core.",
        "Hussh isolates every owner key.",
        "Visit https://one.hushh.ai/ for details.",
    ]
    must_pass_brand = [
        "Welcome to hussh Memory Core (`hushh-labs/hushh-research`).",
        "Visit [hussh.si](https://www.hussh.si) and [hussh One](https://github.com/hushh-labs/hushh-research).",
    ]
    for sample in must_fail_brand:
        has_bad_brand = bool(STRAY_BRAND_RE.search(strip_links_and_urls(strip_markdown_code(sample))))
        has_bad_url = bool(LEGACY_AI_BRAND_URL_RE.search(sample) or LEGACY_HUSH_AI_URL_RE.search(sample))
        if not (has_bad_brand or has_bad_url):
            problems.append(f"self-test failed to flag brand violation: {sample!r}")
    for sample in must_pass_brand:
        has_bad_brand = bool(STRAY_BRAND_RE.search(strip_links_and_urls(strip_markdown_code(sample))))
        has_bad_url = bool(LEGACY_AI_BRAND_URL_RE.search(sample) or LEGACY_HUSH_AI_URL_RE.search(sample))
        if has_bad_brand or has_bad_url:
            problems.append(f"self-test wrongly flagged valid brand line: {sample!r}")

    if not FORBIDDEN_SLANG_RE.search("This is a zero-bloat Python reference core."):
        problems.append("self-test failed to flag defensive zero-bloat slang")
    if FORBIDDEN_SLANG_RE.search("This is a standalone Python reference core."):
        problems.append("self-test wrongly flagged clean standalone prose")

    crushed_mermaid = "```mermaid\nflowchart LR\n  subgraph A\n  end\n  subgraph B\n  end\n  subgraph C\n  end\n```"
    vertical_mermaid = "```mermaid\nflowchart TB\n  subgraph A\n  end\n  subgraph B\n  end\n  subgraph C\n  end\n```"
    if not has_crushed_horizontal_mermaid(crushed_mermaid):
        problems.append("self-test failed to flag wide horizontal multi-subgraph flowchart LR")
    if has_crushed_horizontal_mermaid(vertical_mermaid):
        problems.append("self-test wrongly flagged vertical flowchart TB")

    return problems


def iter_active_docs() -> list[Path]:
    found: set[Path] = set()
    for rel in ACTIVE_DOC_FILES:
        p = REPO_ROOT / rel
        if p.exists():
            found.add(p)
    for rel_dir in ACTIVE_DOC_DIRS:
        d = REPO_ROOT / rel_dir
        if d.exists():
            for md in d.rglob("*.md"):
                found.add(md)
    return sorted(found)


def main() -> int:
    failures: list[str] = self_test()

    # 1. Verify no hand-coded SVG banners remain in docs/assets/brand/ and PNGs meet 2x Retina + aspect ratio floors
    brand_dir = REPO_ROOT / "docs" / "assets" / "brand"
    if not brand_dir.exists():
        failures.append("Missing docs/assets/brand directory")
    else:
        stray_svgs = sorted(brand_dir.glob("*.svg"))
        for svg in stray_svgs:
            failures.append(f"Hand-coded SVG banner prohibited in brand assets: {svg.relative_to(REPO_ROOT)}")
        pngs = sorted(brand_dir.glob("*.png"))
        if not pngs:
            failures.append("Expected 2x Retina PNG brand assets in docs/assets/brand/")
        for png in pngs:
            try:
                pw, ph = read_png_dimensions(png)
                if pw < 2000:
                    failures.append(f"{png.relative_to(REPO_ROOT)}: width {pw}px < 2000px 2x Retina floor")
                if ph / max(pw, 1) < 0.42:
                    failures.append(
                        f"{png.relative_to(REPO_ROOT)}: aspect ratio {ph / pw:.2f} < 0.42 (too skinny for mobile readability)"
                    )
            except ValueError as exc:
                failures.append(str(exc))

    # 2. Verify zero shields.io clutter and mobile/desktop vertical Mermaid layout on root README.md
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    if "shields.io" in readme_text:
        failures.append("README.md: shields.io badges are prohibited on root README.md")
    if has_crushed_horizontal_mermaid(readme_text):
        failures.append("README.md: use vertical 'flowchart TB' instead of multi-subgraph 'flowchart LR' for mobile/desktop readability")

    # 3. Verify every active doc file
    for doc_path in iter_active_docs():
        rel = doc_path.relative_to(REPO_ROOT)
        raw = doc_path.read_text(encoding="utf-8")

        # Em / en dashes anywhere in Markdown
        if "\u2014" in raw or "\u2013" in raw:
            failures.append(f"{rel}: contains forbidden em dash or en dash")

        # Legacy .ai brand links
        for idx, line in enumerate(raw.splitlines(), start=1):
            if LEGACY_AI_BRAND_URL_RE.search(line) or LEGACY_HUSH_AI_URL_RE.search(line):
                failures.append(f"{rel}:{idx}: use canonical hussh.si URL instead of legacy .ai domain")

        # Validate relative Markdown links and <picture> / <img> assets
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", raw):
            href = match.group(1).split("#")[0].strip()
            if not href or href.startswith(("http://", "https://", "mailto:")):
                continue
            target = (doc_path.parent / href).resolve()
            if not target.exists():
                failures.append(f"{rel}: broken relative Markdown link {href!r}")
        for match in re.finditer(r'(?:src|srcset)="([^"]+)"', raw):
            href = match.group(1).strip()
            if not href or href.startswith(("http://", "https://", "data:")):
                continue
            target = (doc_path.parent / href).resolve()
            if not target.exists():
                failures.append(f"{rel}: broken visual asset reference {href!r}")

        # Prose-only checks (strip fenced blocks, inline code, and frontmatter)
        comparable = strip_markdown_code(raw)
        for idx, line in enumerate(comparable.splitlines(), start=1):
            cleaned = strip_links_and_urls(line)

            # Lowercase hussh check
            if STRAY_BRAND_RE.search(cleaned) and not any(p.search(cleaned) for p in ALLOWED_BRAND_LINE_PATTERNS):
                failures.append(f"{rel}:{idx}: spell brand lowercase 'hussh' in prose -> {cleaned.strip()!r}")

            # Information-not-data vocabulary check
            m_data = FORBIDDEN_DATA_PROSE_RE.search(cleaned)
            if m_data:
                failures.append(
                    f'{rel}:{idx}: use "information" instead of "{m_data.group(0)}" in prose -> {cleaned.strip()!r}'
                )

            # Editorial voice check (block defensive internal slang in docs)
            m_slang = FORBIDDEN_SLANG_RE.search(cleaned)
            if m_slang:
                failures.append(
                    f'{rel}:{idx}: avoid internal/defensive phrasing "{m_slang.group(0)}" in docs -> {cleaned.strip()!r}'
                )

    if failures:
        print("ERROR: hussh brand, vocabulary, and asset verification failed:", file=sys.stderr)
        for item in failures:
            print(f" - {item}", file=sys.stderr)
        return 1

    print(
        f"OK: verified {len(iter_active_docs())} active docs + 2x Retina brand assets "
        "(lowercase hussh, hussh.si links, information vocabulary, zero dashes, zero shields.io, valid links)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
