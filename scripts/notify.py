from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Sequence

from .models import RuleBuildDecision

STATUS_BADGE = {
    "OK": "✅ 正常",
    "OK_FIRST_BUILD": "🆕 首次生成",
    "WARN_FALLBACK": "⚠️ 切换备源",
    "WARN_OUTLIER_QUARANTINED": "🛡️ 拦截异常源",
    "WARN_CONFIRMED_CHANGE": "⚠️ 多源确认变动",
    "WARN_DIVERGENCE": "⚠️ 源分歧",
    "FORCED_ACCEPT": "🔓 人工放行",
    "FROZEN_DROP": "🧊 熔断(暴跌)",
    "FROZEN_SPIKE": "🧊 熔断(暴涨)",
    "FROZEN_MAX_LIMIT": "🧊 熔断(超上限)",
    "FROZEN_NO_HEALTHY_SOURCE": "🧊 熔断(无健康源)",
}


def generate_report_markdown(
    decisions: Sequence[RuleBuildDecision],
    updated_at: str | None = None,
) -> str:
    ts = updated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total = len(decisions)
    frozen = [d for d in decisions if d.is_frozen]
    warned = [d for d in decisions if d.is_warning]
    healthy = total - len(frozen)

    lines: List[str] = [
        "# 分流规则自动构建报告",
        "",
        f"- **构建时间**：`{ts}`",
        f"- **规则总数**：`{total}`（正常写入 `{healthy}`，异常熔断保留旧版 `{len(frozen)}`，含告警 `{len(warned)}`）",
        "",
    ]

    if frozen:
        lines.append("## 🚨 异常熔断告警（已自动保留上一版规则）")
        lines.append("")
        for d in frozen:
            badge = STATUS_BADGE.get(d.status, d.status)
            lines.append(f"- **{d.name}** (`{badge}`): 旧版 `{d.old_count}` -> 本次 `{d.new_count}`")
            for note in d.notes:
                lines.append(f"  - {note}")
        lines.append("")

    if warned:
        lines.append("## ⚠️ 多库比对与降级提醒")
        lines.append("")
        for d in warned:
            badge = STATUS_BADGE.get(d.status, d.status)
            lines.append(f"- **{d.name}** (`{badge}`): `{d.old_count}` -> `{d.new_count}`")
            for note in d.notes:
                lines.append(f"  - {note}")
        lines.append("")

    lines.extend(
        [
            "## 📊 全量规则构建明细",
            "",
            "| 分类 | 规则集 | 类型 | 状态 | 旧条数 | 新条数 | 多源采样明细 |",
            "| :--- | :--- | :---: | :--- | :---: | :---: | :--- |",
        ]
    )

    for d in decisions:
        badge = STATUS_BADGE.get(d.status, d.status)
        src_bits = []
        for s in d.source_results:
            if s.status == "OK":
                src_bits.append(f"`{s.source_id}`:{s.raw_count}")
            else:
                src_bits.append(f"~~`{s.source_id}`~~({s.status}:{s.raw_count})")
        if "custom" in d.used_source_ids:
            src_bits.append("`+custom`")
        src_summary = ", ".join(src_bits) if src_bits else "-"
        lines.append(
            f"| {d.category} | `{d.name}` | `{d.rule_type}` | {badge} | {d.old_count} | {d.new_count} | {src_summary} |"
        )

    lines.append("")
    return "\n".join(lines)


def write_github_step_summary(report_md: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        Path(summary_path).write_text(report_md, encoding="utf-8")


def send_telegram_alert_if_configured(decisions: Sequence[RuleBuildDecision]) -> bool:
    """Optionally push a concise alert to Telegram ONLY when a circuit breaker trips."""
    frozen = [d for d in decisions if d.is_frozen]
    quarantined = [d for d in decisions if d.quarantined_source_ids]
    if not frozen and not quarantined:
        return False

    bot_token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TG_CHAT_ID", "").strip()
    if not bot_token or not chat_id:
        return False

    lines = ["🛡️ 规则库构建异常告警"]
    if frozen:
        lines.append(f"\n🧊 触发熔断（已保留旧版）：{len(frozen)} 个")
        for d in frozen:
            lines.append(f"- {d.name}: {d.old_count} -> {d.new_count} ({d.status})")
            if d.notes:
                lines.append(f"  原因: {d.notes[-1]}")
    if quarantined:
        lines.append(f"\n⚠️ 隔离异常上游源：{len(quarantined)} 个规则集")
        for d in quarantined:
            lines.append(f"- {d.name}: 隔离 {', '.join(d.quarantined_source_ids)}")

    payload = json.dumps({"chat_id": chat_id, "text": "\n".join(lines)}).encode("utf-8")
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return getattr(resp, "status", 200) == 200
    except Exception:
        return False
