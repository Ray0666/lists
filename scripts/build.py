from __future__ import annotations

import argparse
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set

from .fetcher import SourceFetcher
from .guard import evaluate_ruleset
from .models import RuleBuildDecision, RuleItem
from .notify import (
    generate_report_markdown,
    send_telegram_alert_if_configured,
    write_github_step_summary,
)
from .parsers import parse_generic_rules
from .renderers import render_egern, render_surge

ROOT_DIR = Path(__file__).resolve().parent.parent

# Header line that changes on every build; ignored when deciding whether a rule file really changed.
_VOLATILE_HEADER_PREFIX = "# UPDATED:"


def _write_text_lf(path: Path, text: str) -> None:
    """Always write LF line endings (Windows text mode would otherwise emit CRLF and cause spurious diffs)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _content_signature(text: str) -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    return "\n".join(line for line in lines if not line.startswith(_VOLATILE_HEADER_PREFIX))


def _write_if_changed(path: Path, text: str) -> bool:
    """Write `text` unless the file already has identical content apart from the `# UPDATED:` timestamp.

    Keeps unchanged rule files byte-identical, so git only commits real rule changes and clients
    are not handed a "new" file every day just because the timestamp moved.
    """
    if path.is_file():
        try:
            if _content_signature(path.read_text(encoding="utf-8")) == _content_signature(text):
                return False
        except (OSError, UnicodeDecodeError):
            pass
    _write_text_lf(path, text)
    return True


def _load_optional_rule_file(path: Path, rule_type: str) -> Set[RuleItem]:
    if not path.is_file():
        return set()
    text = path.read_text(encoding="utf-8")
    rules, _, _ = parse_generic_rules(text, rule_type=rule_type, source_format="auto")
    return rules


def _resolve_override_path(root: Path, rule_cfg: Dict[str, Any], folder: str, cfg_key: str) -> Path:
    explicit = rule_cfg.get(cfg_key)
    if explicit:
        return root / explicit
    safe_name = rule_cfg["name"].replace("/", "_")
    return root / folder / f"{safe_name}.txt"


def _load_baseline(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"rules": {}}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"rules": {}}


def _count_existing_surge_rules(path: Path) -> int:
    if not path.is_file():
        return 0
    return sum(
        1
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def build_all(
    root: Path = ROOT_DIR,
    only: Set[str] | None = None,
    accept_anomaly: Set[str] | None = None,
    dry_run: bool = False,
    no_cache: bool = False,
    cache_dir: Path | None = None,
) -> List[RuleBuildDecision]:
    cfg_path = root / "config" / "rules.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    defaults = cfg.get("global_defaults", {})
    rules_cfg = cfg.get("rules", [])

    baseline_path = root / "state" / "baseline.json"
    baseline = _load_baseline(baseline_path)
    baseline_rules: Dict[str, Any] = baseline.setdefault("rules", {})
    baseline_rules_before = copy.deepcopy(baseline_rules)

    work_cache = cache_dir or (root / ".cache")
    fetcher = SourceFetcher(
        cache_dir=work_cache,
        v2fly_tarball_url=defaults["v2fly_tarball_url"],
        timeout_sec=int(defaults.get("http_timeout_sec", 25)),
        retries=int(defaults.get("http_retries", 3)),
        no_cache=no_cache,
    )

    updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    decisions: List[RuleBuildDecision] = []
    accept_set = accept_anomaly or set()

    for rule_cfg in rules_cfg:
        name = rule_cfg["name"]
        if only and name not in only:
            continue

        rule_type = rule_cfg["rule_type"]
        # IP rule sets don't trigger DNS lookups by default; set `"no_resolve": false` (e.g. Direct/ChinaIP)
        # for sets that should resolve the hostname and match on the resulting IP.
        no_resolve = bool(rule_cfg.get("no_resolve", rule_type == "ip"))
        surge_out = root / "rules" / "surge" / f"{name}.list"
        egern_out = root / "rules" / "egern" / f"{name}.yaml"

        custom_path = _resolve_override_path(root, rule_cfg, "custom", "custom_file")
        exclude_path = _resolve_override_path(root, rule_cfg, "exclude", "exclude_file")
        custom_rules = _load_optional_rule_file(custom_path, rule_type)
        exclude_rules = _load_optional_rule_file(exclude_path, rule_type)

        source_results = [
            fetcher.fetch_source(src_cfg, rule_type=rule_type)
            for src_cfg in rule_cfg.get("sources", [])
        ]

        prev_entry = baseline_rules.get(name, {})
        existing_file_count = _count_existing_surge_rules(surge_out)
        old_count = int(prev_entry.get("count", existing_file_count))
        prev_source_counts = prev_entry.get("source_counts", {})
        has_existing = surge_out.is_file() and egern_out.is_file()

        force = ("ALL" in accept_set) or (name in accept_set)
        decision = evaluate_ruleset(
            rule_cfg=rule_cfg,
            defaults=defaults,
            source_results=source_results,
            custom_rules=custom_rules,
            exclude_rules=exclude_rules,
            old_count=old_count,
            prev_source_counts=prev_source_counts,
            has_existing_output=has_existing,
            force_accept=force,
        )
        decisions.append(decision)

        file_state = ""
        if decision.action == "WRITE" and not dry_run:
            surge_text = render_surge(
                name=name,
                rule_type=rule_type,
                rules=decision.final_rules,
                sources=decision.used_source_ids,
                updated_at=updated_at,
                no_resolve=no_resolve,
            )
            egern_text = render_egern(
                name=name,
                rule_type=rule_type,
                rules=decision.final_rules,
                sources=decision.used_source_ids,
                updated_at=updated_at,
                no_resolve=no_resolve,
            )
            surge_changed = _write_if_changed(surge_out, surge_text)
            egern_changed = _write_if_changed(egern_out, egern_text)
            files_changed = surge_changed or egern_changed
            file_state = " files=updated" if files_changed else " files=unchanged"

            prev_updated_at = prev_entry.get("updated_at")
            baseline_rules[name] = {
                "count": decision.new_count,
                "source_counts": decision.source_counts_for_baseline,
                # Only moves when the published files actually changed
                "updated_at": updated_at if (files_changed or not prev_updated_at) else prev_updated_at,
            }

        print(
            f"[{decision.status:<24}] {name:<26} old={decision.old_count:<6} new={decision.new_count:<6} action={decision.action}{file_state}",
            flush=True,
        )
        for note in decision.notes:
            print(f"    -> {note}", flush=True)

    report_md = generate_report_markdown(decisions, updated_at=updated_at)
    if not dry_run:
        # Leave baseline.json byte-identical when no rule count/source count changed
        if baseline_rules != baseline_rules_before or not baseline_path.is_file():
            baseline["updated_at"] = updated_at
            _write_text_lf(
                baseline_path,
                json.dumps(baseline, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
        _write_text_lf(root / "REPORT.md", report_md)
        write_github_step_summary(report_md)
        send_telegram_alert_if_configured(decisions)

    return decisions


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build personal Surge & Egern rulesets with multi-source cross-checking."
    )
    parser.add_argument(
        "--only",
        help="Comma-separated list of rule names to build (e.g. Telegram,Apple/AppStore).",
    )
    parser.add_argument(
        "--accept-anomaly",
        help="Comma-separated rule names (or ALL) to override drop/spike circuit breaker.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and evaluate rules without writing output files or baseline.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Ignore cached v2fly ETag and force fresh upstream download.",
    )
    parser.add_argument(
        "--fail-on-frozen",
        action="store_true",
        help="Exit with non-zero code (2) if any ruleset trips a circuit breaker.",
    )
    args = parser.parse_args(argv)

    only_set = {x.strip() for x in args.only.split(",") if x.strip()} if args.only else None
    accept_set = (
        {x.strip() for x in args.accept_anomaly.split(",") if x.strip()}
        if args.accept_anomaly
        else None
    )

    decisions = build_all(
        only=only_set,
        accept_anomaly=accept_set,
        dry_run=args.dry_run,
        no_cache=args.no_cache,
    )
    frozen = [d for d in decisions if d.is_frozen]
    if args.fail_on_frozen and frozen:
        print(f"\nERROR: {len(frozen)} ruleset(s) tripped circuit breakers.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
