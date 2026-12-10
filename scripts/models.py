from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

RULE_DOMAIN = "DOMAIN"
RULE_DOMAIN_SUFFIX = "DOMAIN-SUFFIX"
RULE_DOMAIN_KEYWORD = "DOMAIN-KEYWORD"
RULE_DOMAIN_WILDCARD = "DOMAIN-WILDCARD"
RULE_IP_CIDR = "IP-CIDR"
RULE_IP_CIDR6 = "IP-CIDR6"
RULE_IP_ASN = "IP-ASN"

NON_IP_KINDS = frozenset(
    {RULE_DOMAIN, RULE_DOMAIN_SUFFIX, RULE_DOMAIN_KEYWORD, RULE_DOMAIN_WILDCARD}
)
IP_KINDS = frozenset({RULE_IP_CIDR, RULE_IP_CIDR6, RULE_IP_ASN})
ALL_KINDS = NON_IP_KINDS | IP_KINDS

# Canonical display order for Surge .list files
KIND_ORDER = {
    RULE_DOMAIN: 0,
    RULE_DOMAIN_SUFFIX: 1,
    RULE_DOMAIN_KEYWORD: 2,
    RULE_DOMAIN_WILDCARD: 3,
    RULE_IP_CIDR: 4,
    RULE_IP_CIDR6: 5,
    RULE_IP_ASN: 6,
}


@dataclass(frozen=True, order=True)
class RuleItem:
    kind: str
    value: str

    def to_surge_line(self, no_resolve: bool = True) -> str:
        # `no_resolve=False` is for sets like Direct/ChinaIP that SHOULD resolve the hostname when reached.
        if self.kind in IP_KINDS and no_resolve:
            return f"{self.kind},{self.value},no-resolve"
        return f"{self.kind},{self.value}"


@dataclass
class SourceFetchResult:
    source_id: str
    priority: int
    lineage: str = ""
    archived_baseline: bool = False
    optional: bool = False
    stale_cache: bool = False
    status: str = "OK"  # OK, FETCH_ERROR, HTML_ERROR, EMPTY, BELOW_MIN, ABOVE_MAX, OUTLIER_SPIKE, OUTLIER_DROP
    rules: Set[RuleItem] = field(default_factory=set)
    raw_count: int = 0
    skipped_regex_count: int = 0
    skipped_unsupported_count: int = 0
    error: str = ""

    def __post_init__(self) -> None:
        if not self.lineage:
            self.lineage = self.source_id

    @property
    def is_healthy(self) -> bool:
        return self.status == "OK" and len(self.rules) > 0


@dataclass
class RuleBuildDecision:
    name: str
    category: str
    rule_type: str  # "non_ip" or "ip"
    status: str  # OK, OK_FIRST_BUILD, WARN_FALLBACK, WARN_OUTLIER_QUARANTINED, WARN_CONFIRMED_CHANGE, WARN_DIVERGENCE, FROZEN_DROP, FROZEN_SPIKE, FROZEN_MAX_LIMIT, FROZEN_NO_HEALTHY_SOURCE, FORCED_ACCEPT
    action: str  # "WRITE" or "KEEP_EXISTING"
    old_count: int
    new_count: int
    final_rules: List[RuleItem] = field(default_factory=list)
    source_results: List[SourceFetchResult] = field(default_factory=list)
    used_source_ids: List[str] = field(default_factory=list)
    quarantined_source_ids: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    source_counts_for_baseline: Dict[str, int] = field(default_factory=dict)

    @property
    def is_frozen(self) -> bool:
        return self.action == "KEEP_EXISTING" or self.status.startswith("FROZEN_")

    @property
    def is_warning(self) -> bool:
        return self.status.startswith("WARN_")
