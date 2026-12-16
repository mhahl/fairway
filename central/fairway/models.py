"""SQLAlchemy 2.0 ORM models for Fairway state and access logs on PostgreSQL."""

from sqlalchemy import BigInteger, ForeignKey, Index, Integer, LargeBinary, Text, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class FairwayBase(DeclarativeBase):
    """Declarative base for Fairway control-plane state tables."""


class LogsBase(DeclarativeBase):
    """Declarative base for high-churn access log telemetry."""


class Node(FairwayBase):
    __tablename__ = "nodes"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    api_key_hash: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active", server_default="active")
    role: Mapped[str] = mapped_column(Text, nullable=False, default="hybrid", server_default="hybrid")
    engine_type: Mapped[str] = mapped_column(Text, nullable=False, default="caddy", server_default="caddy")
    capabilities_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    tags_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    caddy_version: Mapped[str] = mapped_column(Text, nullable=True, default="", server_default="")
    plugin_version: Mapped[str] = mapped_column(Text, nullable=True, default="", server_default="")
    last_seen: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    total_blocked: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    total_challenged: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    total_requests: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    total_dropped: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    synced_etag: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    synced_config_etag: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    offline_notified: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


Index("idx_nodes_api_key_hash", Node.api_key_hash)


class Decision(FairwayBase):
    __tablename__ = "decisions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    target: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False, default="ban", server_default="ban")
    challenge_difficulty: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    target_engines_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    scenario: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    source: Mapped[str] = mapped_column(Text, nullable=False)
    country: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    asn_org: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    offense_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


Index("idx_decisions_expires", Decision.expires_at)
Index("idx_decisions_source", Decision.source)


class DecisionChangelog(FairwayBase):
    __tablename__ = "decision_changelog"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    decision_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    op: Mapped[str] = mapped_column(Text, nullable=False)  # "upsert" | "delete"
    target: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False, default="ip", server_default="ip")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="ban", server_default="ban")
    challenge_difficulty: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    target_engines_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    source: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    scenario: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


Index("idx_decision_changelog_created", DecisionChangelog.created_at)


class Alert(FairwayBase):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(Text, nullable=False)
    country: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    asn_org: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    scenario: Mapped[str] = mapped_column(Text, nullable=False)
    engine: Mapped[str] = mapped_column(Text, nullable=False, default="http", server_default="http")
    node_name: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    host: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    events_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    sample_urls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    user_agent: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    ref_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    decision_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("decisions.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


Index("idx_alerts_created", Alert.created_at.desc())
Index("idx_alerts_ip", Alert.ip)
Index("idx_alerts_decision_id", Alert.decision_id)
Index("idx_alerts_ip_scenario_created", Alert.ip, Alert.scenario, Alert.created_at.desc())
Index("idx_alerts_engine_created", Alert.engine, Alert.created_at.desc())


class Blocklist(FairwayBase):
    __tablename__ = "blocklists"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False, default="http", server_default="http")
    url: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    format: Mapped[str] = mapped_column(Text, nullable=False, default="lines", server_default="lines")
    auth_header: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="ban", server_default="ban")
    target_engines_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    refresh_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60, server_default="60")
    min_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    etag: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    last_modified: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    last_fetched: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")


class BlocklistEntry(FairwayBase):
    __tablename__ = "blocklist_entries"

    blocklist_id: Mapped[str] = mapped_column(
        Text, ForeignKey("blocklists.id", ondelete="CASCADE"), primary_key=True
    )
    target: Mapped[str] = mapped_column(Text, primary_key=True)
    scope: Mapped[str] = mapped_column(Text, nullable=False)


Index("idx_bl_entries_target", BlocklistEntry.target)


class URLRule(FairwayBase):
    __tablename__ = "url_rules"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False, default="custom", server_default="custom")
    target: Mapped[str] = mapped_column(Text, nullable=False)
    header_name: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    match_type: Mapped[str] = mapped_column(Text, nullable=False)
    negate: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    patterns_json: Mapped[str] = mapped_column(Text, nullable=False)
    methods_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_countries_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_countries_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_asns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_asns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_cidrs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_cidrs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    action: Mapped[str] = mapped_column(
        Text, nullable=False, default="instant_ban", server_default="instant_ban"
    )
    block_status: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    challenge_difficulty: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    rate_limit_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    rate_limit_window_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    count_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=3, server_default="3")
    count_window_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=300, server_default="300")
    ban_duration_sec: Mapped[int] = mapped_column(
        Integer, nullable=False, default=86400, server_default="86400"
    )
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    dry_run: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class Scenario(FairwayBase):
    __tablename__ = "scenarios"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(
        Text, nullable=False, default="behavioral", server_default="behavioral"
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    source_engines_json: Mapped[str] = mapped_column(
        Text, nullable=False, default='["http"]', server_default='["http"]'
    )
    target_engines_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    group_by: Mapped[str] = mapped_column(Text, nullable=False, default="ip", server_default="ip")
    metric: Mapped[str] = mapped_column(Text, nullable=False, default="count", server_default="count")
    match_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    window_sec: Mapped[int] = mapped_column(Integer, nullable=False)
    distinct_paths: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    ignore_static_assets: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    methods_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_paths_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_countries_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_countries_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_asns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_asns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    include_cidrs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_cidrs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="ban", server_default="ban")
    challenge_difficulty: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    ban_duration_sec: Mapped[int] = mapped_column(
        Integer, nullable=False, default=14400, server_default="14400"
    )
    cooldown_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    dry_run: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class Allowlist(FairwayBase):
    __tablename__ = "allowlists"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    cidr: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False, default="allow", server_default="allow")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class OffenseHistory(FairwayBase):
    __tablename__ = "offense_history"

    ip: Mapped[str] = mapped_column(Text, primary_key=True)
    offense_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    last_ban_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


Index("idx_offense_history_last_ban", OffenseHistory.last_ban_at)


class PowPolicy(FairwayBase):
    __tablename__ = "pow_policies"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    difficulty: Mapped[int] = mapped_column(Integer, nullable=False, default=4, server_default="4")
    mode: Mapped[str] = mapped_column(Text, nullable=False, default="auto", server_default="auto")
    include_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exclude_hosts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    exempt_paths_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default='["/robots.txt", "/favicon.ico", "/.well-known/", "/healthz"]',
        server_default='["/robots.txt", "/favicon.ico", "/.well-known/", "/healthz"]',
    )
    exempt_user_agents_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]", server_default="[]"
    )
    exempt_static_assets: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    enabled: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    dry_run: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class Setting(FairwayBase):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)


class SystemBlob(FairwayBase):
    __tablename__ = "system_blobs"

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    sha256: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class ApiToken(FairwayBase):
    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    token_prefix: Mapped[str] = mapped_column(Text, nullable=False)
    token_hash: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    scopes_json: Mapped[str] = mapped_column(
        Text, nullable=False, default='["*"]', server_default='["*"]'
    )
    created_by: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    last_used_at: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0, server_default="0")
    last_used_ip: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    revoked: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


Index("idx_api_tokens_hash", ApiToken.token_hash)


class AccessLog(LogsBase):
    __tablename__ = "access_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(BigInteger, nullable=False)
    node_id: Mapped[str] = mapped_column(Text, nullable=False)
    node_name: Mapped[str] = mapped_column(Text, nullable=False)
    ip: Mapped[str] = mapped_column(Text, nullable=False)
    country: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    host: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    method: Mapped[str] = mapped_column(Text, nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    status: Mapped[int] = mapped_column(Integer, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    ua: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    rule_id: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="allow", server_default="allow")
    ref_id: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")


Index("idx_logs_ts", AccessLog.ts.desc())
Index("idx_logs_ip_ts", AccessLog.ip, AccessLog.ts.desc())
Index(
    "idx_logs_ref",
    AccessLog.ref_id,
    postgresql_where=text("ref_id != ''"),
)
Index("idx_logs_host_ts", AccessLog.host, AccessLog.ts.desc())


class SecurityEvent(LogsBase):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(BigInteger, nullable=False)
    node_id: Mapped[str] = mapped_column(Text, nullable=False)
    node_name: Mapped[str] = mapped_column(Text, nullable=False)
    engine: Mapped[str] = mapped_column(Text, nullable=False, default="ssh", server_default="ssh")
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    ip: Mapped[str] = mapped_column(Text, nullable=False)
    country: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    asn_org: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    service: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    username: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    action: Mapped[str] = mapped_column(Text, nullable=False, default="observed", server_default="observed")
    rule_id: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    attributes_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    ref_id: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")


Index("idx_sec_events_ts", SecurityEvent.ts.desc())
Index("idx_sec_events_ip_ts", SecurityEvent.ip, SecurityEvent.ts.desc())
Index("idx_sec_events_engine_ts", SecurityEvent.engine, SecurityEvent.ts.desc())
Index("idx_sec_events_type_ts", SecurityEvent.event_type, SecurityEvent.ts.desc())
Index("idx_sec_events_node_ts", SecurityEvent.node_name, SecurityEvent.ts.desc())
