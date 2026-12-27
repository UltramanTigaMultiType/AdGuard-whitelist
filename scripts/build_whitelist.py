#!/usr/bin/env python3
"""Build one AdGuard whitelist from several upstream rule lists.

Only exception ("whitelist") rules whose line starts with ``@@`` are kept.
Blocking rules, comments, and cosmetic exceptions (such as ``#@#``) are
dropped, then the remaining rules are deduplicated and sorted.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

SOURCES: tuple[tuple[str, str], ...] = (
    (
        "adblockfilters-lite",
        "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilterslite.txt",
    ),
    (
        "adblockdns-lite",
        "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdnslite.txt",
    ),
    (
        "GOODBYEADS-allow",
        "https://raw.githubusercontent.com/8680/GOODBYEADS/master/data/rules/allow.txt",
    ),
    (
        "AdGuard-Rules-whitelist",
        "https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/whitelist.txt",
    ),
    (
        "adblockfilters",
        "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilters.txt",
    ),
    (
        "adblockdns",
        "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdns.txt",
    ),
)

USER_AGENT = "adguard-whitelist-builder/1.0"


@dataclass(frozen=True)
class SourceResult:
    name: str
    url: str
    rules: tuple[str, ...]


def fetch_text(url: str, *, timeout: float, retries: int) -> str:
    """Download *url* as text, retrying transient network failures."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/plain, */*;q=0.1"},
    )
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise urllib.error.HTTPError(
                        url,
                        response.status,
                        response.reason,
                        response.headers,
                        None,
                    )
                return response.read().decode("utf-8-sig", errors="replace")
        except Exception as exc:  # noqa: BLE001 - any network error is retryable
            if attempt == retries:
                raise RuntimeError(
                    f"failed to download {url} after {retries} attempts: {exc}"
                ) from exc
            delay = 5 * attempt
            print(
                f"  {url}: {exc}; retrying in {delay}s ({attempt}/{retries})",
                file=sys.stderr,
            )
            time.sleep(delay)
    raise AssertionError("unreachable")


def extract_whitelist(text: str) -> tuple[str, ...]:
    """Return non-empty whitelist rules (lines starting with ``@@``)."""
    rules: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if len(line) > 2 and line.startswith("@@"):
            rules.append(line)
    return tuple(rules)


def render(
    rules: list[str],
    results: list[SourceResult],
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "[Adblock Plus 2.0]",
        "! Title: AdGuard 合并白名单",
        "! Description: 仅保留以 @@ 开头的白名单（例外）规则",
        f"! Generated at: {generated_at}",
        f"! Total rules: {len(rules)}",
        "! Sources:",
    ]
    for result in results:
        lines.append(
            f"! - {result.name}: {result.url}"
            f" ({len(result.rules)} 条白名单规则)"
        )
    repo = os.environ.get("GITHUB_REPOSITORY")
    if repo:
        lines.append(f"! Homepage: https://github.com/{repo}")
    lines.append("! ")
    lines.extend(rules)
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download rule lists and keep only their whitelist rules."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist/whitelist.txt"),
        help="output file (default: dist/whitelist.txt)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="socket timeout in seconds for each download (default: 120)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=3,
        help="number of download attempts per source (default: 3)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=6,
        help="maximum number of concurrent downloads (default: 6)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.retries < 1:
        print("error: --retries must be at least 1", file=sys.stderr)
        return 2

    print(f"Downloading {len(SOURCES)} whitelist sources...")
    results_by_url: dict[str, SourceResult] = {}
    errors: list[str] = []

    with ThreadPoolExecutor(max_workers=max(1, min(args.jobs, len(SOURCES)))) as pool:
        futures = {
            pool.submit(
                fetch_text,
                url,
                timeout=args.timeout,
                retries=args.retries,
            ): (name, url)
            for name, url in SOURCES
        }
        for future in as_completed(futures):
            name, url = futures[future]
            try:
                text = future.result()
            except Exception as exc:  # noqa: BLE001 - report every failed source
                message = f"{name}: {exc}"
                errors.append(message)
                print(f"ERROR: {message}", file=sys.stderr)
                continue

            rules = extract_whitelist(text)
            if not rules:
                message = f"{name}: no whitelist rules found in downloaded file"
                errors.append(message)
                print(f"ERROR: {message}", file=sys.stderr)
                continue

            results_by_url[url] = SourceResult(name=name, url=url, rules=rules)
            print(f"  {name}: {len(rules)} whitelist rules")

    if errors:
        print(
            "Aborting without updating the output because some sources failed.",
            file=sys.stderr,
        )
        return 1
    if len(results_by_url) != len(SOURCES):
        print("error: not all sources were processed", file=sys.stderr)
        return 1

    results = [results_by_url[url] for _, url in SOURCES]
    merged = sorted(
        {rule for result in results for rule in result.rules},
        key=lambda rule: (rule.casefold(), rule),
    )
    if not merged:
        print("error: the merged whitelist is empty", file=sys.stderr)
        return 1
    if any(not rule.startswith("@@") for rule in merged):
        print("error: a non-whitelist rule leaked into the output", file=sys.stderr)
        return 1

    content = render(merged, results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(args.output.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    temporary.replace(args.output)

    print(
        f"Wrote {len(merged)} unique whitelist rules to {args.output} "
        f"({len(content.encode('utf-8'))} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
