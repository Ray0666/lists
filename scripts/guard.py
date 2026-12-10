from __future__ import annotations

import statistics
from typing import Any, Dict, List, Optional, Set

from .models import RuleBuildDecision, RuleItem, SourceFetchResult
from .optimizer import optimize_rules


def _normalized_source_size(src: SourceFetchResult, excludes: Set[RuleItem]) -> int:
    if not src.rules:
        return 0
    return len(optimize_rules(src.rules, excludes))


def evaluate_ruleset(
    rule_cfg: Dict[str, Any],
    defaults: Dict[str, Any],
    source_results: List[SourceFetchResult],
    custom_rules: Set[RuleItem],
    exclude_rules: Set[RuleItem],
    old_count: int = 0,
    prev_source_counts: Optional[Dict[str, int]] = None,
    has_existing_output: bool = False,
    force_accept: bool = False,
) -> RuleBuildDecision:
    """Run multi-source cross-check, outlier quarantine, and bidirectional circuit breaker."""
    name = rule_cfg["name"]
    category = rule_cfg.get("category", "General")
    rule_type = rule_cfg["rule_type"]
    strategy = rule_cfg.get("merge_strategy", "consensus_union")
    min_rules = int(rule_cfg.get("min_rules", 1))
    max_rules = int(rule_cfg.get("max_rules", 100000))

    max_drop_ratio = float(rule_cfg.get("max_drop_ratio", defaults.get("max_drop_ratio", 0.5)))
    max_spike_ratio = float(rule_cfg.get("max_spike_ratio", defaults.get("max_spike_ratio", 2.0)))
    min_spike_abs = int(rule_cfg.get("min_spike_abs", defaults.get("min_spike_abs", 40)))
    outlier_spike_ratio = float(defaults.get("outlier_spike_ratio", 2.5))
    outlier_spike_abs = int(defaults.get("outlier_spike_abs", 50))
    outlier_drop_ratio = float(defaults.get("outlier_drop_ratio", 0.3))
    min_confirm_sources = int(defaults.get("min_confirm_sources", 2))

    prev_src_map = prev_source_counts or {}
    notes: List[str] = []
    quarantined: List[str] = []

    # Optimize each healthy source individually so comparisons use clean counts
    normalized_counts: Dict[str, int] = {}
    has_custom_seed = len(custom_rules) >= min_rules

    # ------------------------------------------------------------------
    # Stage 1: Per-source hard sanity bounds (catches 3000-line poison!)
    # ------------------------------------------------------------------
    stage1_healthy: List[SourceFetchResult] = []
    for src in sorted(source_results, key=lambda s: s.priority):
        if src.status != "OK":
            if not src.optional:
                notes.append(f"源 `{src.source_id}` 拉取异常 ({src.status}: {src.error or '无详情'})")
            continue

        norm_count = _normalized_source_size(src, exclude_rules)
        normalized_counts[src.source_id] = norm_count

        if norm_count == 0:
            src.status = "EMPTY"
            notes.append(f"源 `{src.source_id}` 过滤后为空，已忽略")
            continue

        if norm_count > max_rules:
            src.status = "ABOVE_MAX"
            quarantined.append(src.source_id)
            notes.append(
                f"源 `{src.source_id}` 规则数 {norm_count} 超过硬上限 {max_rules}（疑似毒库/暴涨），已隔离"
            )
            continue

        if not has_custom_seed and norm_count < min_rules:
            src.status = "BELOW_MIN"
            quarantined.append(src.source_id)
            notes.append(
                f"源 `{src.source_id}` 规则数 {norm_count} 低于硬下限 {min_rules}（疑似截断），已隔离"
            )
            continue

        stage1_healthy.append(src)

    # ------------------------------------------------------------------
    # Stage 2: Cross-source outlier rejection (多库横向比对)
    # ------------------------------------------------------------------
    healthy: List[SourceFetchResult] = list(stage1_healthy)

    if strategy == "consensus_union" and len(stage1_healthy) >= 3:
        counts = [normalized_counts[s.source_id] for s in stage1_healthy]
        med = statistics.median(counts)
        filtered: List[SourceFetchResult] = []
        for src in stage1_healthy:
            n = normalized_counts[src.source_id]
            spike_limit = max(med * outlier_spike_ratio, med + outlier_spike_abs)
            if n > spike_limit:
                src.status = "OUTLIER_SPIKE"
                quarantined.append(src.source_id)
                notes.append(
                    f"多库比对拦截：源 `{src.source_id}` ({n}条) 远超其他源中位数 ({med:.0f}条)，判定异常暴涨并隔离"
                )
                continue
            if med >= 15 and n < med * outlier_drop_ratio:
                src.status = "OUTLIER_DROP"
                quarantined.append(src.source_id)
                notes.append(
                    f"多库比对拦截：源 `{src.source_id}` ({n}条) 远低于其他源中位数 ({med:.0f}条)，判定异常暴跌并隔离"
                )
                continue
            filtered.append(src)
        healthy = filtered

    elif strategy == "consensus_union" and len(stage1_healthy) == 2:
        s1, s2 = stage1_healthy[0], stage1_healthy[1]
        n1, n2 = normalized_counts[s1.source_id], normalized_counts[s2.source_id]
        lo, hi = min(n1, n2), max(n1, n2)
        if hi > max(lo * outlier_spike_ratio, lo + outlier_spike_abs):
            # Two sources sharply diverge — use historical baseline to pick the trustworthy one
            if old_count > 0:
                ref1 = prev_src_map.get(s1.source_id, old_count)
                ref2 = prev_src_map.get(s2.source_id, old_count)
                dev1 = abs(n1 - ref1) / max(ref1, 1)
                dev2 = abs(n2 - ref2) / max(ref2, 1)
                if dev1 <= 0.5 and dev2 > 0.5:
                    s2.status = "OUTLIER_SPIKE" if n2 > n1 else "OUTLIER_DROP"
                    quarantined.append(s2.source_id)
                    healthy = [s1]
                    notes.append(
                        f"双源分歧：保留贴近历史的 `{s1.source_id}` ({n1}条)，隔离偏离源 `{s2.source_id}` ({n2}条)"
                    )
                elif dev2 <= 0.5 and dev1 > 0.5:
                    s1.status = "OUTLIER_SPIKE" if n1 > n2 else "OUTLIER_DROP"
                    quarantined.append(s1.source_id)
                    healthy = [s2]
                    notes.append(
                        f"双源分歧：保留贴近历史的 `{s2.source_id}` ({n2}条)，隔离偏离源 `{s1.source_id}` ({n1}条)"
                    )
                else:
                    notes.append(
                        f"双源显著分歧且均偏离历史：`{s1.source_id}` ({n1}条) vs `{s2.source_id}` ({n2}条)，交由历史熔断裁决"
                    )
            else:
                # First build with divergence: keep higher-priority source and warn
                s2.status = "OUTLIER_SPIKE" if n2 > n1 else "OUTLIER_DROP"
                quarantined.append(s2.source_id)
                healthy = [s1]
                notes.append(
                    f"首次构建双源分歧：`{s1.source_id}` ({n1}条) vs `{s2.source_id}` ({n2}条)，默认采用高优先级源并隔离后者，请人工复核"
                )

    # ------------------------------------------------------------------
    # Stage 3: Merge healthy sources according to strategy
    # ------------------------------------------------------------------
    merged_raw: Set[RuleItem] = set(custom_rules)
    used_sources: List[SourceFetchResult] = []
    used_fallback = False

    if healthy:
        if strategy == "primary_cross_checked":
            chosen = healthy[0]
            # Check if primary itself fell back to a lower-priority source
            all_non_opt = sorted(
                [s for s in source_results if not s.optional], key=lambda s: s.priority
            )
            if all_non_opt and chosen.source_id != all_non_opt[0].source_id:
                used_fallback = True
                notes.append(
                    f"主源 `{all_non_opt[0].source_id}` 不可用，已自动切换至备用源 `{chosen.source_id}`"
                )
            merged_raw |= chosen.rules
            used_sources = [chosen]
        else:
            for src in healthy:
                merged_raw |= src.rules
                used_sources.append(src)
    elif has_custom_seed:
        if source_results:
            used_fallback = True
            notes.append("所有远程上游均不可用，仅使用本地 custom 规则兜底")
    else:
        return RuleBuildDecision(
            name=name,
            category=category,
            rule_type=rule_type,
            status="FROZEN_NO_HEALTHY_SOURCE",
            action="KEEP_EXISTING" if has_existing_output else "KEEP_EXISTING",
            old_count=old_count,
            new_count=0,
            final_rules=[],
            source_results=source_results,
            used_source_ids=[],
            quarantined_source_ids=quarantined,
            notes=notes + ["无任何通过校验的健康上游源，已触发熔断保留旧版"],
        )

    final_rules = optimize_rules(merged_raw, exclude_rules)
    new_count = len(final_rules)
    used_source_ids = [s.source_id for s in used_sources]
    if custom_rules:
        used_source_ids.append("custom")

    baseline_source_counts = {
        s.source_id: normalized_counts[s.source_id]
        for s in healthy
        if s.source_id in normalized_counts
    }

    # ------------------------------------------------------------------
    # Stage 4: Final hard bounds + historical drop/spike circuit breaker
    # ------------------------------------------------------------------
    if not force_accept:
        if new_count > max_rules:
            return RuleBuildDecision(
                name=name,
                category=category,
                rule_type=rule_type,
                status="FROZEN_MAX_LIMIT",
                action="KEEP_EXISTING",
                old_count=old_count,
                new_count=new_count,
                final_rules=[],
                source_results=source_results,
                used_source_ids=used_source_ids,
                quarantined_source_ids=quarantined,
                notes=notes + [f"合并后总条数 {new_count} 超过硬上限 {max_rules}，熔断保留旧版"],
            )
        if new_count < min_rules:
            return RuleBuildDecision(
                name=name,
                category=category,
                rule_type=rule_type,
                status="FROZEN_DROP",
                action="KEEP_EXISTING",
                old_count=old_count,
                new_count=new_count,
                final_rules=[],
                source_results=source_results,
                used_source_ids=used_source_ids,
                quarantined_source_ids=quarantined,
                notes=notes + [f"合并后总条数 {new_count} 低于硬下限 {min_rules}，熔断保留旧版"],
            )

    if old_count > 0 and not force_accept:
        drop_threshold = old_count * (1.0 - max_drop_ratio)
        spike_threshold = max(old_count * max_spike_ratio, old_count + min_spike_abs)

        # Case A: Severe drop (>50% by default)
        if new_count < drop_threshold:
            # Multi-source confirmation counted by DISTINCT upstream lineage
            # (e.g. v2fly + MetaCubeX share lineage `v2fly_dlc` -> only 1 independent vote!).
            confirming_by_lineage: Dict[str, List[str]] = {}
            for s in healthy:
                if (
                    not s.archived_baseline
                    and not s.stale_cache
                    and s.source_id in prev_src_map
                    and prev_src_map[s.source_id] > 0
                    and normalized_counts[s.source_id] < prev_src_map[s.source_id] * 0.65
                ):
                    confirming_by_lineage.setdefault(s.lineage, []).append(s.source_id)

            distinct_votes = len(confirming_by_lineage)
            lineage_desc = ", ".join(
                f"{lin}({ '/'.join(sids) })" for lin, sids in sorted(confirming_by_lineage.items())
            )
            if distinct_votes >= min_confirm_sources:
                notes.append(
                    f"条数较旧版下降 ({old_count} -> {new_count})，但已有 {distinct_votes} 个独立上游源系同步确认 ({lineage_desc})，允许更新"
                )
                return RuleBuildDecision(
                    name=name,
                    category=category,
                    rule_type=rule_type,
                    status="WARN_CONFIRMED_CHANGE",
                    action="WRITE",
                    old_count=old_count,
                    new_count=new_count,
                    final_rules=final_rules,
                    source_results=source_results,
                    used_source_ids=used_source_ids,
                    quarantined_source_ids=quarantined,
                    notes=notes,
                    source_counts_for_baseline=baseline_source_counts,
                )

            return RuleBuildDecision(
                name=name,
                category=category,
                rule_type=rule_type,
                status="FROZEN_DROP",
                action="KEEP_EXISTING",
                old_count=old_count,
                new_count=new_count,
                final_rules=[],
                source_results=source_results,
                used_source_ids=used_source_ids,
                quarantined_source_ids=quarantined,
                notes=notes
                + [
                    f"触发暴跌熔断：{old_count} -> {new_count}（跌幅超 {int(max_drop_ratio*100)}%），独立上游源系仅 {distinct_votes}/{min_confirm_sources} 票确认"
                    + (f" [{lineage_desc}]" if lineage_desc else "")
                    + "，保留旧版"
                ],
            )

        # Case B: Severe spike (>200% and >+min_spike_abs by default)
        if new_count > spike_threshold:
            confirming_by_lineage = {}
            for s in healthy:
                if (
                    not s.archived_baseline
                    and not s.stale_cache
                    and s.source_id in prev_src_map
                    and prev_src_map[s.source_id] > 0
                    and normalized_counts[s.source_id]
                    > max(prev_src_map[s.source_id] * 1.6, prev_src_map[s.source_id] + 25)
                ):
                    confirming_by_lineage.setdefault(s.lineage, []).append(s.source_id)

            distinct_votes = len(confirming_by_lineage)
            lineage_desc = ", ".join(
                f"{lin}({ '/'.join(sids) })" for lin, sids in sorted(confirming_by_lineage.items())
            )
            if distinct_votes >= min_confirm_sources:
                notes.append(
                    f"条数较旧版大幅增长 ({old_count} -> {new_count})，但已有 {distinct_votes} 个独立上游源系同步确认 ({lineage_desc})，允许更新"
                )
                return RuleBuildDecision(
                    name=name,
                    category=category,
                    rule_type=rule_type,
                    status="WARN_CONFIRMED_CHANGE",
                    action="WRITE",
                    old_count=old_count,
                    new_count=new_count,
                    final_rules=final_rules,
                    source_results=source_results,
                    used_source_ids=used_source_ids,
                    quarantined_source_ids=quarantined,
                    notes=notes,
                    source_counts_for_baseline=baseline_source_counts,
                )

            return RuleBuildDecision(
                name=name,
                category=category,
                rule_type=rule_type,
                status="FROZEN_SPIKE",
                action="KEEP_EXISTING",
                old_count=old_count,
                new_count=new_count,
                final_rules=[],
                source_results=source_results,
                used_source_ids=used_source_ids,
                quarantined_source_ids=quarantined,
                notes=notes
                + [
                    f"触发暴涨熔断：{old_count} -> {new_count}（涨幅超阈值 {int(spike_threshold)}），独立上游源系仅 {distinct_votes}/{min_confirm_sources} 票确认"
                    + (f" [{lineage_desc}]" if lineage_desc else "")
                    + "，保留旧版"
                ],
            )

    stale_sources = [s.source_id for s in used_sources if s.stale_cache]
    if stale_sources:
        notes.append(f"以下上游本轮网络检查失败，临时使用了本地旧缓存：{', '.join(stale_sources)}")

    # Normal write path
    if force_accept:
        status = "FORCED_ACCEPT"
        notes.append("已通过 --accept-anomaly 强制放行更新")
    elif quarantined:
        status = "WARN_OUTLIER_QUARANTINED"
    elif used_fallback or stale_sources:
        status = "WARN_FALLBACK"
    elif old_count == 0:
        status = "OK_FIRST_BUILD"
    else:
        status = "OK"

    return RuleBuildDecision(
        name=name,
        category=category,
        rule_type=rule_type,
        status=status,
        action="WRITE",
        old_count=old_count,
        new_count=new_count,
        final_rules=final_rules,
        source_results=source_results,
        used_source_ids=used_source_ids,
        quarantined_source_ids=quarantined,
        notes=notes,
        source_counts_for_baseline=baseline_source_counts,
    )
