from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from datetime import datetime as _real_datetime
from datetime import timezone as _tz
from pathlib import Path
from unittest.mock import patch

from scripts.build import ROOT_DIR, build_all
from scripts.fetcher import SourceFetcher
from scripts.guard import evaluate_ruleset
from scripts.models import (
    RULE_DOMAIN,
    RULE_DOMAIN_KEYWORD,
    RULE_DOMAIN_SUFFIX,
    RULE_DOMAIN_WILDCARD,
    RULE_IP_ASN,
    RULE_IP_CIDR,
    RULE_IP_CIDR6,
    RuleItem,
    SourceFetchResult,
)
from scripts.optimizer import optimize_rules
from scripts.parsers import (
    looks_like_html_or_error,
    parse_generic_rules,
    parse_v2fly_dlc,
)
from scripts.renderers import (
    render_egern,
    render_surge,
    validate_egern_yaml,
    validate_surge_content,
)


def _domain_items(prefix: str, count: int) -> set[RuleItem]:
    return {RuleItem(RULE_DOMAIN_SUFFIX, f"{prefix}{i}.example.com") for i in range(count)}


def _fixed_clock(ts: str):
    """Freeze the build timestamp so consecutive builds in one test get distinct `# UPDATED:` values."""
    fixed = _real_datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=_tz.utc)

    class _Clock:
        @staticmethod
        def now(tz=None):
            return fixed

    return patch("scripts.build.datetime", _Clock)


class TestParsersAndOptimizer(unittest.TestCase):
    def test_v2fly_dlc_include_and_attr_filters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            (data_dir / "icloud").write_text(
                "icloud.com\nicloud.com.cn @cn\nfull:mask.icloud.com\n",
                encoding="utf-8",
            )
            (data_dir / "apple").write_text(
                "# comment\n"
                "include:icloud\n"
                "apple.com\n"
                "apple.com.cn @cn\n"
                "keyword:applecdn\n"
                "regexp:^foo[0-9]+\\.apple\\.com$\n",
                encoding="utf-8",
            )

            all_apple, skipped_re, _ = parse_v2fly_dlc(data_dir, "apple")
            self.assertEqual(skipped_re, 1)
            self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "apple.com"), all_apple)
            self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "icloud.com"), all_apple)
            self.assertIn(RuleItem(RULE_DOMAIN, "mask.icloud.com"), all_apple)
            self.assertIn(RuleItem(RULE_DOMAIN_KEYWORD, "applecdn"), all_apple)

            cn_only, _, _ = parse_v2fly_dlc(data_dir, "apple@cn")
            self.assertEqual(
                cn_only,
                {
                    RuleItem(RULE_DOMAIN_SUFFIX, "apple.com.cn"),
                    RuleItem(RULE_DOMAIN_SUFFIX, "icloud.com.cn"),
                },
            )

            non_cn, _, _ = parse_v2fly_dlc(data_dir, "apple@-cn")
            self.assertNotIn(RuleItem(RULE_DOMAIN_SUFFIX, "apple.com.cn"), non_cn)
            self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "apple.com"), non_cn)

    def test_v2fly_include_attribute_filtering(self) -> None:
        """`include:starbucks @cn` must ONLY import @cn entries (not starbucks.co.jp);
        `include:alibaba @-!cn` must exclude @!cn entries."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            (data_dir / "starbucks").write_text(
                "starbucks.co.jp\nstarbucks.com\nstarbucks.com.cn @cn\n",
                encoding="utf-8",
            )
            (data_dir / "alibaba").write_text(
                "alibaba.com\nalibabacloud.com @!cn\n",
                encoding="utf-8",
            )
            (data_dir / "cn").write_text(
                "include:starbucks @cn\ninclude:alibaba @-!cn\n",
                encoding="utf-8",
            )

            cn_rules, _, _ = parse_v2fly_dlc(data_dir, "cn")
            self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "starbucks.com.cn"), cn_rules)
            self.assertNotIn(RuleItem(RULE_DOMAIN_SUFFIX, "starbucks.co.jp"), cn_rules)
            self.assertNotIn(RuleItem(RULE_DOMAIN_SUFFIX, "starbucks.com"), cn_rules)
            self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "alibaba.com"), cn_rules)
            self.assertNotIn(RuleItem(RULE_DOMAIN_SUFFIX, "alibabacloud.com"), cn_rules)

    def test_generic_parser_splits_non_ip_and_ip(self) -> None:
        mixed = """
        # Mixed ACL4SSR-style Telegram list
        DOMAIN-SUFFIX,t.me
        DOMAIN-SUFFIX,telegram.org
        DOMAIN,api.telegram.org
        DOMAIN-KEYWORD,telegram
        DOMAIN-WILDCARD,*.cdn-telegram.org
        USER-AGENT,Telegram*
        PROCESS-NAME,Telegram.exe
        IP-CIDR,91.108.4.0/22,no-resolve
        IP-CIDR6,2001:b28:f23d::/48,no-resolve
        IP-ASN,62041,no-resolve
        """
        non_ip, _, unsup_non_ip = parse_generic_rules(mixed, "non_ip")
        ip_only, _, _ = parse_generic_rules(mixed, "ip")

        self.assertEqual(len(non_ip), 5)
        self.assertIn(RuleItem(RULE_DOMAIN_SUFFIX, "t.me"), non_ip)
        self.assertIn(RuleItem(RULE_DOMAIN_WILDCARD, "*.cdn-telegram.org"), non_ip)
        self.assertGreaterEqual(unsup_non_ip, 5)  # UA, PROCESS-NAME, 3 IP rules skipped

        self.assertEqual(
            ip_only,
            {
                RuleItem(RULE_IP_CIDR, "91.108.4.0/22"),
                RuleItem(RULE_IP_CIDR6, "2001:b28:f23d::/48"),
                RuleItem(RULE_IP_ASN, "62041"),
            },
        )

    def test_domain_set_and_metacubex_and_yaml_payload(self) -> None:
        text = """
        payload:
          - '+.openai.com'
          - '.chatgpt.com'
          - 'api.openai.com'
          - '149.154.160.0/20'
        """
        non_ip, _, _ = parse_generic_rules(text, "non_ip")
        self.assertEqual(
            non_ip,
            {
                RuleItem(RULE_DOMAIN_SUFFIX, "openai.com"),
                RuleItem(RULE_DOMAIN_SUFFIX, "chatgpt.com"),
                RuleItem(RULE_DOMAIN, "api.openai.com"),
            },
        )
        ip_only, _, _ = parse_generic_rules(text, "ip")
        self.assertEqual(ip_only, {RuleItem(RULE_IP_CIDR, "149.154.160.0/20")})

        # Verify canary watermark domain is stripped cleanly
        with_wm, _, _ = parse_generic_rules(
            "DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe\nDOMAIN-SUFFIX,t.me\n",
            "non_ip",
        )
        self.assertEqual(with_wm, {RuleItem(RULE_DOMAIN_SUFFIX, "t.me")})

    def test_html_error_detection(self) -> None:
        self.assertTrue(looks_like_html_or_error("<!DOCTYPE html><html><title>404</title></html>"))
        self.assertTrue(looks_like_html_or_error("404: Not Found"))
        self.assertFalse(looks_like_html_or_error("DOMAIN-SUFFIX,google.com\n"))

    def test_optimizer_dedup_excludes_and_cidr_collapse(self) -> None:
        rules = {
            RuleItem(RULE_DOMAIN_SUFFIX, "tiktok.com"),
            RuleItem(RULE_DOMAIN_SUFFIX, "v16.tiktok.com"),  # redundant
            RuleItem(RULE_DOMAIN, "www.tiktok.com"),  # redundant
            RuleItem(RULE_DOMAIN_SUFFIX, "snssdk.com"),  # excluded
            RuleItem(RULE_DOMAIN, "log.snssdk.com"),  # excluded by suffix
            RuleItem(RULE_IP_CIDR, "192.0.2.0/25"),
            RuleItem(RULE_IP_CIDR, "192.0.2.128/25"),  # collapses to /24
        }
        excludes = {RuleItem(RULE_DOMAIN_SUFFIX, "snssdk.com")}
        out = optimize_rules(rules, excludes)
        self.assertEqual(
            out,
            [
                RuleItem(RULE_DOMAIN_SUFFIX, "tiktok.com"),
                RuleItem(RULE_IP_CIDR, "192.0.2.0/24"),
            ],
        )


class TestMultiSourceGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.defaults = {
            "max_drop_ratio": 0.5,
            "max_spike_ratio": 2.0,
            "min_spike_abs": 40,
            "outlier_spike_ratio": 2.5,
            "outlier_spike_abs": 50,
            "outlier_drop_ratio": 0.3,
            "min_confirm_sources": 2,
        }
        self.tg_cfg = {
            "name": "Telegram",
            "category": "Social",
            "rule_type": "non_ip",
            "merge_strategy": "consensus_union",
            "min_rules": 5,
            "max_rules": 150,
        }

    def test_telegram_3000_poison_blocked_by_hard_cap(self) -> None:
        """BM7-style 3000+ Telegram bug must be quarantined while healthy sources still succeed."""
        sources = [
            SourceFetchResult("v2fly", 1, rules=_domain_items("tg", 20), raw_count=20),
            SourceFetchResult("metacubex", 2, rules=_domain_items("tg", 22), raw_count=22),
            SourceFetchResult("sukka", 3, rules=_domain_items("tg", 18), raw_count=18),
            SourceFetchResult("poisoned_repo", 4, rules=_domain_items("junk", 3200), raw_count=3200),
        ]
        dec = evaluate_ruleset(
            self.tg_cfg, self.defaults, sources, set(), set(), old_count=22
        )
        self.assertEqual(dec.action, "WRITE")
        self.assertEqual(dec.status, "WARN_OUTLIER_QUARANTINED")
        self.assertIn("poisoned_repo", dec.quarantined_source_ids)
        self.assertEqual(dec.new_count, 22)
        self.assertEqual(sources[3].status, "ABOVE_MAX")

    def test_sneaky_outlier_under_hard_cap_caught_by_cross_check(self) -> None:
        """Even if a bad source has 130 rules (< max_rules=150), median cross-check isolates it."""
        sources = [
            SourceFetchResult("v2fly", 1, rules=_domain_items("tg", 20), raw_count=20),
            SourceFetchResult("metacubex", 2, rules=_domain_items("tg", 22), raw_count=22),
            SourceFetchResult("sukka", 3, rules=_domain_items("tg", 18), raw_count=18),
            SourceFetchResult("sneaky", 4, rules=_domain_items("bad", 130), raw_count=130),
        ]
        dec = evaluate_ruleset(
            self.tg_cfg, self.defaults, sources, set(), set(), old_count=22
        )
        self.assertEqual(dec.action, "WRITE")
        self.assertEqual(dec.status, "WARN_OUTLIER_QUARANTINED")
        self.assertIn("sneaky", dec.quarantined_source_ids)
        self.assertEqual(sources[3].status, "OUTLIER_SPIKE")
        self.assertEqual(dec.new_count, 22)

    def test_drop_over_50_percent_frozen_without_confirmation(self) -> None:
        """If total count drops >50% and <2 independent sources confirm, freeze existing file."""
        cfg = {
            "name": "Direct/ChinaDomain",
            "category": "Direct",
            "rule_type": "non_ip",
            "merge_strategy": "primary_cross_checked",
            "min_rules": 10,
            "max_rules": 100000,
        }
        sources = [
            SourceFetchResult("primary", 1, rules=_domain_items("cn", 40), raw_count=40),
            SourceFetchResult("ref1", 2, rules=_domain_items("cn", 100), raw_count=100),
            SourceFetchResult("ref2", 3, rules=_domain_items("cn", 98), raw_count=98),
        ]
        dec = evaluate_ruleset(
            cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=100,
            prev_source_counts={"primary": 100, "ref1": 100, "ref2": 98},
            has_existing_output=True,
        )
        self.assertEqual(dec.status, "FROZEN_DROP")
        self.assertEqual(dec.action, "KEEP_EXISTING")

    def test_drop_over_50_percent_allowed_with_multi_source_confirmation(self) -> None:
        """If >=2 DISTINCT lineages both dropped similarly, allow with warning."""
        sources = [
            SourceFetchResult("v2fly", 1, lineage="v2fly_dlc", rules=_domain_items("x", 40), raw_count=40),
            SourceFetchResult("sukka", 2, lineage="sukka", rules=_domain_items("x", 42), raw_count=42),
        ]
        dec = evaluate_ruleset(
            self.tg_cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=100,
            prev_source_counts={"v2fly": 95, "sukka": 98},
            has_existing_output=True,
        )
        self.assertEqual(dec.status, "WARN_CONFIRMED_CHANGE")
        self.assertEqual(dec.action, "WRITE")
        self.assertEqual(dec.new_count, 42)

    def test_same_lineage_sources_count_as_single_vote_on_drop(self) -> None:
        """v2fly + MetaCubeX share lineage `v2fly_dlc`: simultaneous 21 -> 7 drop must FREEZE."""
        anthropic_cfg = {
            "name": "Anthropic",
            "category": "AI",
            "rule_type": "non_ip",
            "merge_strategy": "consensus_union",
            "min_rules": 3,
            "max_rules": 150,
        }
        sources = [
            SourceFetchResult("v2fly_anthropic", 1, lineage="v2fly_dlc", rules=_domain_items("cl", 7), raw_count=7),
            SourceFetchResult("metacubex_anthropic", 2, lineage="v2fly_dlc", rules=_domain_items("cl", 7), raw_count=7),
        ]
        dec = evaluate_ruleset(
            anthropic_cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=21,
            prev_source_counts={"v2fly_anthropic": 21, "metacubex_anthropic": 21},
            has_existing_output=True,
        )
        self.assertEqual(dec.status, "FROZEN_DROP")
        self.assertEqual(dec.action, "KEEP_EXISTING")
        self.assertTrue(any("1/2" in n for n in dec.notes))

    def test_single_source_spike_frozen_and_force_accept(self) -> None:
        sources = [
            SourceFetchResult("only_src", 1, rules=_domain_items("x", 120), raw_count=120),
        ]
        dec = evaluate_ruleset(
            self.tg_cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=20,
            prev_source_counts={"only_src": 20},
            has_existing_output=True,
        )
        self.assertEqual(dec.status, "FROZEN_SPIKE")
        self.assertEqual(dec.action, "KEEP_EXISTING")

        # Manual override should let it pass
        dec_forced = evaluate_ruleset(
            self.tg_cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=20,
            prev_source_counts={"only_src": 20},
            has_existing_output=True,
            force_accept=True,
        )
        self.assertEqual(dec_forced.status, "FORCED_ACCEPT")
        self.assertEqual(dec_forced.action, "WRITE")
        self.assertEqual(dec_forced.new_count, 120)

    def test_two_source_divergence_picks_historical_match(self) -> None:
        sources = [
            SourceFetchResult("v2fly", 1, rules=_domain_items("tg", 22), raw_count=22),
            SourceFetchResult("bad_b", 2, rules=_domain_items("bad", 140), raw_count=140),
        ]
        dec = evaluate_ruleset(
            self.tg_cfg,
            self.defaults,
            sources,
            set(),
            set(),
            old_count=20,
            prev_source_counts={"v2fly": 20, "bad_b": 21},
            has_existing_output=True,
        )
        self.assertEqual(dec.action, "WRITE")
        self.assertIn("bad_b", dec.quarantined_source_ids)
        self.assertEqual(dec.new_count, 22)


class TestRenderersAndEndToEnd(unittest.TestCase):
    def test_surge_and_egern_rendering_and_validation(self) -> None:
        items = [
            RuleItem(RULE_DOMAIN, "api.telegram.org"),
            RuleItem(RULE_DOMAIN_SUFFIX, "t.me"),
            RuleItem(RULE_DOMAIN_KEYWORD, "telegram"),
            RuleItem(RULE_DOMAIN_WILDCARD, "*.cdn-telegram.org"),
            RuleItem(RULE_IP_CIDR, "91.108.4.0/22"),
            RuleItem(RULE_IP_CIDR6, "2001:b28:f23d::/48"),
            RuleItem(RULE_IP_ASN, "62041"),
        ]
        surge = render_surge("TelegramAll", "mixed", items, ["v2fly"])
        validate_surge_content(surge, expected_count=len(items))
        self.assertIn("IP-CIDR,91.108.4.0/22,no-resolve", surge)
        self.assertIn("IP-ASN,62041,no-resolve", surge)

        egern = render_egern("TelegramAll", "mixed", items, ["v2fly"])
        validate_egern_yaml(egern, expected_count=len(items))
        self.assertIn('  - "*.cdn-telegram.org"', egern)
        self.assertIn('  - "2001:b28:f23d::/48"', egern)
        self.assertIn('  - "AS62041"', egern)

    def test_ip_no_resolve_flag_controls_surge_and_egern_output(self) -> None:
        items = [RuleItem(RULE_IP_CIDR, "1.0.1.0/24"), RuleItem(RULE_IP_CIDR6, "2400:3200::/32")]
        # Default: IP rule sets never trigger DNS lookups
        surge = render_surge("Telegram_IP", "ip", items, ["x"])
        self.assertIn("IP-CIDR,1.0.1.0/24,no-resolve", surge)
        self.assertIn("IP-CIDR6,2400:3200::/32,no-resolve", surge)
        # Egern documents no_resolve as a top-level key of the rule-set FILE
        egern = render_egern("Telegram_IP", "ip", items, ["x"])
        self.assertIn("\nno_resolve: true\nip_cidr_set:\n", egern)

        # no_resolve=False (Direct/ChinaIP): resolve the hostname, then match on the IP
        surge_res = render_surge("Direct/ChinaIP", "ip", items, ["x"], no_resolve=False)
        self.assertIn("IP-CIDR,1.0.1.0/24\n", surge_res)
        self.assertNotIn("no-resolve", surge_res)
        self.assertNotIn("no_resolve", render_egern("Direct/ChinaIP", "ip", items, ["x"], no_resolve=False))

        # Domain-only sets never carry the Egern flag
        self.assertNotIn(
            "no_resolve", render_egern("Telegram", "non_ip", [RuleItem(RULE_DOMAIN_SUFFIX, "t.me")], ["x"])
        )

    def test_egern_validator_accepts_only_boolean_no_resolve(self) -> None:
        validate_egern_yaml("no_resolve: true\nip_cidr_set:\n  - 1.0.1.0/24\n", expected_count=1)
        with self.assertRaises(ValueError):
            validate_egern_yaml("no_resolve: maybe\nip_cidr_set:\n  - 1.0.1.0/24\n", expected_count=1)
        with self.assertRaises(ValueError):
            # list items must belong to a *_set key, never to no_resolve
            validate_egern_yaml("no_resolve: true\n  - 1.0.1.0/24\n", expected_count=1)

    def test_unchanged_rebuild_keeps_files_untouched_and_ip_flags_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            up = root / "mock_upstreams"
            up.mkdir()
            (up / "tg.list").write_text("DOMAIN-SUFFIX,t.me\nDOMAIN-SUFFIX,telegram.org\n", encoding="utf-8")
            (up / "tg_ip.txt").write_text("91.108.4.0/22\n149.154.160.0/20\n", encoding="utf-8")
            (up / "cn_ip.txt").write_text("1.0.1.0/24\n1.0.2.0/23\n", encoding="utf-8")

            def _rule(name: str, rule_type: str, src: str, **extra) -> dict:
                rule = {
                    "name": name,
                    "category": "Test",
                    "rule_type": rule_type,
                    "merge_strategy": "consensus_union",
                    "min_rules": 1,
                    "max_rules": 100,
                    "sources": [
                        {"id": name.lower().replace("/", "_"), "kind": "local_file", "path": str(up / src), "priority": 1}
                    ],
                }
                rule.update(extra)
                return rule

            cfg = {
                "global_defaults": {"v2fly_tarball_url": "https://example.invalid/unused.tar.gz"},
                "rules": [
                    _rule("Telegram", "non_ip", "tg.list"),
                    _rule("Telegram_IP", "ip", "tg_ip.txt"),
                    _rule("Direct/ChinaIP", "ip", "cn_ip.txt", no_resolve=False),
                ],
            }
            (root / "config" / "rules.json").write_text(json.dumps(cfg), encoding="utf-8")
            surge = root / "rules" / "surge"
            egern = root / "rules" / "egern"
            baseline = root / "state" / "baseline.json"

            # Day 1: first build
            with _fixed_clock("2026-01-01 00:00:00"):
                build_all(root=root)
            day1 = {p: p.read_bytes() for p in (root / "rules").rglob("*") if p.is_file()}
            baseline_day1 = baseline.read_bytes()
            for content in day1.values():
                self.assertNotIn(b"\r", content, "rule files must use LF even when built on Windows")

            # IP sets skip DNS by default; Direct/ChinaIP (no_resolve: false) resolves in both clients
            self.assertIn("IP-CIDR,91.108.4.0/22,no-resolve", (surge / "Telegram_IP.list").read_text(encoding="utf-8"))
            self.assertIn("\nno_resolve: true\n", (egern / "Telegram_IP.yaml").read_text(encoding="utf-8"))
            cn_surge = (surge / "Direct" / "ChinaIP.list").read_text(encoding="utf-8")
            self.assertIn("IP-CIDR,1.0.1.0/24\n", cn_surge)
            self.assertNotIn("no-resolve", cn_surge)
            self.assertNotIn("no_resolve", (egern / "Direct" / "ChinaIP.yaml").read_text(encoding="utf-8"))
            self.assertNotIn("no_resolve", (egern / "Telegram.yaml").read_text(encoding="utf-8"))

            # Day 2: identical upstreams -> rule files and baseline stay byte-identical (no timestamp churn)
            with _fixed_clock("2026-01-02 00:00:00"):
                dec2 = build_all(root=root)
            self.assertTrue(all(d.action == "WRITE" for d in dec2))
            day2 = {p: p.read_bytes() for p in (root / "rules").rglob("*") if p.is_file()}
            self.assertEqual(day2, day1)
            self.assertEqual(baseline.read_bytes(), baseline_day1)
            self.assertIn("2026-01-02 00:00:00", (root / "REPORT.md").read_text(encoding="utf-8"))

            # Day 3: Telegram gains a domain -> only Telegram's files (and its baseline entry) move
            (up / "tg.list").write_text(
                "DOMAIN-SUFFIX,t.me\nDOMAIN-SUFFIX,telegram.org\nDOMAIN-SUFFIX,telegram.me\n", encoding="utf-8"
            )
            with _fixed_clock("2026-01-03 00:00:00"):
                build_all(root=root)
            self.assertIn("# UPDATED: 2026-01-03 00:00:00 UTC", (surge / "Telegram.list").read_text(encoding="utf-8"))
            self.assertIn("# UPDATED: 2026-01-03 00:00:00 UTC", (egern / "Telegram.yaml").read_text(encoding="utf-8"))
            self.assertEqual((surge / "Telegram_IP.list").read_bytes(), day1[surge / "Telegram_IP.list"])
            state = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(state["rules"]["Telegram"]["updated_at"], "2026-01-03 00:00:00 UTC")
            self.assertEqual(state["rules"]["Telegram_IP"]["updated_at"], "2026-01-01 00:00:00 UTC")

    def test_end_to_end_build_and_freeze_preserves_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "mock_upstreams").mkdir()

            # Create mock Day 1 upstreams
            (root / "mock_upstreams" / "tg_a.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,tg{i}.org" for i in range(20)), encoding="utf-8"
            )
            (root / "mock_upstreams" / "tg_b.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,tg{i}.org" for i in range(22)), encoding="utf-8"
            )
            (root / "mock_upstreams" / "tg_c.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,tg{i}.org" for i in range(19)), encoding="utf-8"
            )
            (root / "mock_upstreams" / "oa_a.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,oa{i}.com" for i in range(50)), encoding="utf-8"
            )
            (root / "mock_upstreams" / "oa_b.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,oa{i}.com" for i in range(48)), encoding="utf-8"
            )

            cfg = {
                "global_defaults": {
                    "max_drop_ratio": 0.5,
                    "max_spike_ratio": 2.0,
                    "min_spike_abs": 40,
                    "outlier_spike_ratio": 2.5,
                    "outlier_spike_abs": 50,
                    "outlier_drop_ratio": 0.3,
                    "min_confirm_sources": 2,
                    "v2fly_tarball_url": "https://example.invalid/unused.tar.gz",
                },
                "rules": [
                    {
                        "name": "Telegram",
                        "category": "Social",
                        "rule_type": "non_ip",
                        "merge_strategy": "consensus_union",
                        "min_rules": 5,
                        "max_rules": 150,
                        "sources": [
                            {"id": "tg_a", "kind": "local_file", "path": str(root / "mock_upstreams" / "tg_a.list"), "priority": 1},
                            {"id": "tg_b", "kind": "local_file", "path": str(root / "mock_upstreams" / "tg_b.list"), "priority": 2},
                            {"id": "tg_c", "kind": "local_file", "path": str(root / "mock_upstreams" / "tg_c.list"), "priority": 3},
                        ],
                    },
                    {
                        "name": "OpenAI",
                        "category": "AI",
                        "rule_type": "non_ip",
                        "merge_strategy": "primary_cross_checked",
                        "min_rules": 5,
                        "max_rules": 200,
                        "sources": [
                            {"id": "oa_a", "kind": "local_file", "path": str(root / "mock_upstreams" / "oa_a.list"), "priority": 1},
                            {"id": "oa_b", "kind": "local_file", "path": str(root / "mock_upstreams" / "oa_b.list"), "priority": 2},
                        ],
                    },
                ],
            }
            (root / "config" / "rules.json").write_text(json.dumps(cfg), encoding="utf-8")

            # Day 1: clean initial build
            dec1 = build_all(root=root)
            self.assertEqual([d.status for d in dec1], ["OK_FIRST_BUILD", "OK_FIRST_BUILD"])
            oa_surge_day1 = (root / "rules" / "surge" / "OpenAI.list").read_text(encoding="utf-8")
            oa_egern_day1 = (root / "rules" / "egern" / "OpenAI.yaml").read_text(encoding="utf-8")

            # Day 2: tg_c gets poisoned with 3200 rules; oa_a drops >50% (50 -> 15) while oa_b stays 48
            (root / "mock_upstreams" / "tg_c.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,poison{i}.xyz" for i in range(3200)), encoding="utf-8"
            )
            (root / "mock_upstreams" / "oa_a.list").write_text(
                "\n".join(f"DOMAIN-SUFFIX,oa{i}.com" for i in range(15)), encoding="utf-8"
            )

            dec2 = build_all(root=root)
            by_name = {d.name: d for d in dec2}
            self.assertEqual(by_name["Telegram"].status, "WARN_OUTLIER_QUARANTINED")
            self.assertEqual(by_name["Telegram"].new_count, 22)
            self.assertEqual(by_name["OpenAI"].status, "FROZEN_DROP")
            self.assertEqual(by_name["OpenAI"].action, "KEEP_EXISTING")

            # Verify OpenAI files were NOT overwritten
            self.assertEqual((root / "rules" / "surge" / "OpenAI.list").read_text(encoding="utf-8"), oa_surge_day1)
            self.assertEqual((root / "rules" / "egern" / "OpenAI.yaml").read_text(encoding="utf-8"), oa_egern_day1)
            # Verify REPORT.md contains alert section
            report = (root / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("异常熔断告警", report)
            self.assertIn("OpenAI", report)
            self.assertIn("tg_c", report)

    def test_real_config_and_override_files_are_valid(self) -> None:
        cfg_path = ROOT_DIR / "config" / "rules.json"
        raw_cfg_text = cfg_path.read_text(encoding="utf-8")
        self.assertNotIn("blackmatrix7", raw_cfg_text, "BM7 archived repo must not be referenced in config/rules.json")
        cfg = json.loads(raw_cfg_text)
        rules = cfg["rules"]
        names = [r["name"] for r in rules]
        self.assertEqual(len(names), len(set(names)), "Duplicate rule names in config/rules.json")

        by_name = {r["name"]: r for r in rules}
        # Telegram_IP merges mainstream upstreams via consensus_union and excludes ACL4SSR
        tg_ip_cfg = by_name["Telegram_IP"]
        tg_ip_sources = tg_ip_cfg["sources"]
        self.assertEqual(tg_ip_cfg["merge_strategy"], "consensus_union")
        self.assertIn("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.list", [s["url"] for s in tg_ip_sources])
        self.assertFalse(any("ACL4SSR" in s.get("url", "") for s in tg_ip_sources))
        # TikTok relies on upstreams + custom without hardcoded exclude_file
        self.assertNotIn("exclude_file", by_name["TikTok"])
        self.assertFalse((ROOT_DIR / "exclude" / "TikTok.txt").exists())
        self.assertIn("WhatsApp", by_name)
        # MetaAI must hook up v2fly live dataset; Emby and NodeSeek are intentionally omitted
        self.assertEqual(by_name["MetaAI"]["sources"][0]["target"], "meta-ai")
        self.assertNotIn("Emby", by_name)
        self.assertNotIn("NodeSeek", by_name)
        # Direct/ChinaIP must resolve hostnames; every other IP set must never trigger DNS lookups
        self.assertIs(by_name["Direct/ChinaIP"].get("no_resolve"), False)
        for r in rules:
            if r["rule_type"] == "ip" and r["name"] != "Direct/ChinaIP":
                self.assertTrue(r.get("no_resolve", True), f"{r['name']} must not trigger DNS lookups")

        # Verify Apple rules are finely split (not merged into one)
        apple_rules = [n for n in names if n.startswith("Apple/")]
        self.assertGreaterEqual(len(apple_rules), 8)
        for expected in (
            "Apple/AppStore",
            "Apple/AppleMusic",
            "Apple/iCloud",
            "Apple/iCloudPrivateRelay",
            "Apple/AppleID",
            "Apple/AppleIntelligence",
            "Apple/AppleCN",
            "Apple/Apple",
        ):
            self.assertIn(expected, names)

        for r in rules:
            self.assertIn(r["rule_type"], ("non_ip", "ip"))
            self.assertLess(r["min_rules"], r["max_rules"])
            if "custom_file" in r:
                cpath = ROOT_DIR / r["custom_file"]
                self.assertTrue(cpath.is_file(), f"Missing custom file {cpath}")
                parsed, _, _ = parse_generic_rules(cpath.read_text(encoding="utf-8"), r["rule_type"])
                self.assertGreater(len(parsed), 0, f"Custom file {cpath} parsed to 0 rules")
            if "exclude_file" in r:
                epath = ROOT_DIR / r["exclude_file"]
                self.assertTrue(epath.is_file(), f"Missing exclude file {epath}")
                parsed, _, _ = parse_generic_rules(epath.read_text(encoding="utf-8"), r["rule_type"])
                self.assertGreater(len(parsed), 0, f"Exclude file {epath} parsed to 0 rules")


class TestFetcherCache(unittest.TestCase):
    @staticmethod
    def _make_v2fly_tarball(files: dict[str, str]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for fname, content in files.items():
                data = content.encode("utf-8")
                info = tarfile.TarInfo(name=f"domain-list-community-master/data/{fname}")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def test_v2fly_cache_rechecks_upstream_every_run_and_falls_back_on_error(self) -> None:
        tar_v1 = self._make_v2fly_tarball({"meta-ai": "meta.ai\n"})
        tar_v2 = self._make_v2fly_tarball({"meta-ai": "meta.ai\nmetaaiusercontent.com\n"})

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / ".cache"

            # Run 1: initial download (200)
            f1 = SourceFetcher(cache_dir=cache_dir, v2fly_tarball_url="https://example.test/v2fly.tar.gz")
            with patch.object(f1, "_http_get_bytes", return_value=(200, tar_v1, {"etag": '"v1"'})) as m1:
                res1 = f1.fetch_source({"id": "v2fly_meta_ai", "kind": "v2fly_dlc", "target": "meta-ai"}, "non_ip")
                self.assertEqual(m1.call_count, 1)
                self.assertFalse(res1.stale_cache)
                self.assertEqual(res1.raw_count, 1)

            # Run 2 (new fetcher = next VPS cron): sends If-None-Match and receives 304
            f2 = SourceFetcher(cache_dir=cache_dir, v2fly_tarball_url="https://example.test/v2fly.tar.gz")
            with patch.object(f2, "_http_get_bytes", return_value=(304, b"", {"etag": '"v1"'})) as m2:
                res2 = f2.fetch_source({"id": "v2fly_meta_ai", "kind": "v2fly_dlc", "target": "meta-ai"}, "non_ip")
                self.assertEqual(m2.call_count, 1)
                _, kwargs = m2.call_args
                self.assertEqual(kwargs["extra_headers"]["If-None-Match"], '"v1"')
                self.assertFalse(res2.stale_cache)
                self.assertEqual(res2.raw_count, 1)

            # Run 3: upstream updated (200) -> atomically replaces cache with v2
            f3 = SourceFetcher(cache_dir=cache_dir, v2fly_tarball_url="https://example.test/v2fly.tar.gz")
            with patch.object(f3, "_http_get_bytes", return_value=(200, tar_v2, {"etag": '"v2"'})):
                res3 = f3.fetch_source({"id": "v2fly_meta_ai", "kind": "v2fly_dlc", "target": "meta-ai"}, "non_ip")
                self.assertFalse(res3.stale_cache)
                self.assertEqual(res3.raw_count, 2)

            # Run 4: upstream fails -> falls back to v2 cache with stale_cache=True
            f4 = SourceFetcher(cache_dir=cache_dir, v2fly_tarball_url="https://example.test/v2fly.tar.gz")
            with patch.object(f4, "_http_get_bytes", side_effect=RuntimeError("network down")):
                res4 = f4.fetch_source({"id": "v2fly_meta_ai", "kind": "v2fly_dlc", "target": "meta-ai"}, "non_ip")
                self.assertTrue(res4.stale_cache)
                self.assertEqual(res4.raw_count, 2)


if __name__ == "__main__":
    unittest.main()
