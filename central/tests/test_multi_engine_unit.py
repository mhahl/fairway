"""Pure-Python unit tests for Fairway Central multi-engine logic (no PostgreSQL/Redis required)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from fairway.cache import (
    normalize_source_engines,
    normalize_tags,
    normalize_target_engines,
    normalize_target_selectors,
    selectors_match_node,
    target_matches_surface,
)
from fairway.engine import (
    BehavioralEngine,
    _format_sample_event,
    _merge_target_engines,
    _targets_cover,
)
from fairway.models import Alert, Blocklist, Decision, Node, Scenario, SecurityEvent
from fairway.node_config import normalize_node_config
from fairway.rule_catalog import _scenario_signature, summarize_scenario
from fairway.yaml_io import dump_scenario_yaml, load_and_validate_yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_target_and_source_engine_normalization():
    assert normalize_target_engines(None) == ()
    assert normalize_target_engines([]) == ()
    assert normalize_target_engines(["http"]) == ("http",)
    assert normalize_target_engines(["host"]) == ("host",)
    # Having both http and host collapses to () (All engines)
    assert normalize_target_engines(["http", "host"]) == ()
    assert normalize_target_engines('["host"]') == ("host",)

    assert target_matches_surface([], "http") is True
    assert target_matches_surface([], "host") is True
    assert target_matches_surface(["http"], "http") is True
    assert target_matches_surface(["http"], "host") is False
    assert target_matches_surface(["host"], "http") is False
    assert target_matches_surface(["host"], "host") is True

    assert normalize_source_engines(None) == ("http",)
    assert normalize_source_engines(["ssh"]) == ("ssh",)
    assert normalize_source_engines(["*"]) == ("*",)
    assert normalize_source_engines(["http", "ssh"]) == ("http", "ssh")


def test_target_engine_monotonic_union_and_coverage():
    assert _merge_target_engines(["http"], ["host"]) == ()
    assert _merge_target_engines(["http"], ["http"]) == ("http",)
    assert _merge_target_engines([], ["host"]) == ()
    assert _merge_target_engines(["host"], []) == ()

    assert _targets_cover([], ["http"]) is True
    assert _targets_cover([], ["host"]) is True
    assert _targets_cover(["http"], ["http"]) is True
    assert _targets_cover(["http"], ["host"]) is False
    assert _targets_cover(["http"], []) is False


def test_ssh_scenario_matching_and_sample_formatting():
    class _DummyRedis:
        def register_script(self, _src):
            return None

    eng = BehavioralEngine(db=None, cache=None, redis_store=_DummyRedis())
    ssh_ev = {
        "engine": "ssh",
        "event_type": "ssh.auth_failed",
        "ip": "203.0.113.5",
        "username": "root",
        "service": "sshd",
        "action": "observed",
        "message": "Failed password for root from 203.0.113.5 port 54321 ssh2",
        "attributes": {"auth_method": "password", "invalid_user": False},
    }
    http_ev = {
        "engine": "http",
        "ip": "203.0.113.5",
        "method": "GET",
        "host": "app.example.com",
        "path": "/login",
        "status": 401,
        "action": "allow",
    }

    sc_ssh_bf = {
        "id": "sc_ssh_bf",
        "kind": "ssh_bruteforce",
        "enabled": True,
        "ignore_static_assets": False,
        "source_engines": ("ssh",),
        "match": {},
    }
    assert eng._scenario_matches_scope(sc_ssh_bf, ssh_ev, server_now=1700000000, static=False) is True
    assert eng._scenario_matches_event(sc_ssh_bf, ssh_ev, static=False) is True
    assert eng._scenario_matches_scope(sc_ssh_bf, http_ev, server_now=1700000000, static=False) is False

    sc_root_trap = {
        "id": "sc_root",
        "kind": "custom",
        "enabled": True,
        "ignore_static_assets": False,
        "source_engines": ("ssh",),
        "match": {
            "event_types": ["ssh.auth_failed", "ssh.invalid_user"],
            "services": ["sshd"],
            "usernames": ["root", "admin"],
            "attributes": {"auth_method": "password"},
        },
    }
    assert eng._scenario_matches_scope(sc_root_trap, ssh_ev, server_now=1700000000, static=False) is True
    assert eng._scenario_matches_event(sc_root_trap, ssh_ev, static=False) is True

    # Excluded username does not match
    sc_excl = {
        "id": "sc_excl",
        "kind": "ssh_bruteforce",
        "source_engines": ("ssh",),
        "match": {"exclude_usernames": ["root"]},
    }
    assert eng._scenario_matches_event(sc_excl, ssh_ev, static=False) is False

    # Sample formatting includes SSH context
    sample = _format_sample_event(ssh_ev)
    assert "ssh.auth_failed" in sample
    assert "user=root" in sample


def test_node_config_normalizes_enforce_blocklists():
    norm = normalize_node_config({"dry_run": True, "enforce_blocklists": False, "sync_interval_sec": 20})
    assert norm["dry_run"] is True
    assert norm["enforce_blocklists"] is False
    assert norm["sync_interval_sec"] == 20


def test_seed_ssh_scenarios_crd_parse_and_roundtrip():
    seed_file = REPO_ROOT / "deploy" / "k8s" / "base" / "rules" / "scenarios" / "04-ssh-host-security.yaml"
    assert seed_file.is_file()
    parsed = load_and_validate_yaml(seed_file.read_text(encoding="utf-8"))
    scenarios = parsed.get("scenarios") or []
    assert len(scenarios) == 4
    by_id = {s["id"]: s for s in scenarios}
    assert "ssh_bruteforce" in by_id
    assert "ssh_user_enumeration" in by_id
    assert by_id["ssh_bruteforce"]["source_engines"] == ["ssh"]
    assert by_id["ssh_bruteforce"]["target_engines"] == []
    assert by_id["ssh_user_enumeration"]["metric"] == "distinct_users"

    # Reject challenge action on SSH scenario
    bad_yaml = """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: bad-ssh-pow
spec:
  displayName: Bad SSH PoW
  sourceEngines: ["ssh"]
  kind: ssh_bruteforce
  action: challenge
  threshold: 5
  windowSec: 60
"""
    with pytest.raises(ValueError, match="challenge"):
        load_and_validate_yaml(bad_yaml)

    # Reject challenge action targeting host firewalls
    bad_host_pow = """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: bad-host-pow
spec:
  displayName: Bad Host PoW
  sourceEngines: ["http"]
  targetEngines: ["host"]
  kind: rate_flood
  action: challenge
  threshold: 100
  windowSec: 60
  banDurationSec: 3600
"""
    with pytest.raises(ValueError, match="challenge"):
        load_and_validate_yaml(bad_host_pow)

    # Round-trip export preserves sourceEngines & targetEngines
    sc_row = by_id["ssh_user_enumeration"]
    exported = dump_scenario_yaml(
        {
            **sc_row,
            "source_engines_json": json.dumps(sc_row["source_engines"]),
            "target_engines_json": json.dumps(sc_row["target_engines"]),
            "match_json": json.dumps(sc_row.get("match") or {}),
            "methods_json": "[]",
            "include_hosts_json": "[]",
            "exclude_hosts_json": "[]",
            "include_paths_json": "[]",
            "exclude_paths_json": "[]",
            "include_countries_json": "[]",
            "exclude_countries_json": "[]",
            "include_asns_json": "[]",
            "exclude_asns_json": "[]",
            "include_cidrs_json": "[]",
            "exclude_cidrs_json": "[]",
        }
    )
    reparsed = load_and_validate_yaml(exported)
    assert len(reparsed["scenarios"]) == 1
    re_sc = reparsed["scenarios"][0]
    assert re_sc["source_engines"] == ["ssh"]
    assert re_sc["target_engines"] == []
    assert re_sc["metric"] == "distinct_users"


def test_blocklist_catalog_includes_blocklistde_ssh():
    cat_path = REPO_ROOT / "central" / "seed" / "blocklist_catalog.yaml"
    docs = yaml.safe_load(cat_path.read_text(encoding="utf-8"))
    entries = docs.get("blocklists") if isinstance(docs, dict) else docs
    ids = {e["id"] for e in entries}
    assert "blocklistde_ssh" in ids


def test_rule_catalog_ssh_summaries_and_model_columns():
    sc = {
        "id": "ssh_user_enumeration",
        "name": "SSH Username Enumeration",
        "kind": "ssh_user_enum",
        "source_engines": ["ssh"],
        "target_engines": [],
        "group_by": "ip",
        "metric": "distinct_users",
        "threshold": 4,
        "window_sec": 600,
        "action": "ban",
        "ban_duration_sec": 28800,
    }
    sig = _scenario_signature(sc)
    summary = summarize_scenario(sc)
    assert ("ssh",) in sig or any("ssh" in str(x) for x in sig)
    assert "4" in summary

    # Verify new ORM columns and SecurityEvent table exist
    assert hasattr(Node, "engine_type")
    assert hasattr(Node, "capabilities_json")
    assert hasattr(Decision, "target_engines_json")
    assert hasattr(Alert, "engine")
    assert hasattr(Blocklist, "target_engines_json")
    assert hasattr(Scenario, "source_engines_json")
    assert hasattr(Scenario, "target_engines_json")
    assert SecurityEvent.__tablename__ == "security_events"


def test_agent_sshd_parser_matches_central_seeded_scenarios():
    """End-to-end contract test: agent parse_sshd_line() -> Central seeded SSH scenarios."""
    import sys

    agent_dir = str(REPO_ROOT / "agent")
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)

    from fairway_agent.collectors.sshd import parse_sshd_line

    class _DummyRedis:
        def register_script(self, _src):
            return None

    eng = BehavioralEngine(db=None, cache=None, redis_store=_DummyRedis())
    seed_file = REPO_ROOT / "deploy" / "k8s" / "base" / "rules" / "scenarios" / "04-ssh-host-security.yaml"
    parsed = load_and_validate_yaml(seed_file.read_text(encoding="utf-8"))
    by_id = {
        s["id"]: {**s, "enabled": True, "ignore_static_assets": False}
        for s in parsed["scenarios"]
    }

    ev_root = parse_sshd_line(
        "Dec 15 12:00:01 h1 sshd[101]: Failed password for root from 203.0.113.5 port 54321 ssh2"
    )
    assert ev_root is not None
    assert eng._scenario_matches_scope(by_id["ssh_bruteforce"], ev_root, server_now=1700000000, static=False)
    assert eng._scenario_matches_event(by_id["ssh_bruteforce"], ev_root, static=False)
    assert eng._scenario_matches_scope(by_id["ssh_root_bruteforce"], ev_root, server_now=1700000000, static=False)
    assert eng._scenario_matches_event(by_id["ssh_root_bruteforce"], ev_root, static=False)

    ev_inv = parse_sshd_line(
        "2026-12-15T12:00:02+00:00 h1 sshd-session[102]: Invalid user ghost from 203.0.113.5 port 54322"
    )
    assert ev_inv is not None
    assert eng._scenario_matches_scope(by_id["ssh_user_enumeration"], ev_inv, server_now=1700000000, static=False)
    assert eng._scenario_matches_event(by_id["ssh_user_enumeration"], ev_inv, static=False)
    assert not eng._scenario_matches_event(by_id["ssh_root_bruteforce"], ev_inv, static=False)


def test_engine_tags_or_matching_and_yaml_target_tags():
    # Tag normalization drops invalid chars/reserved surface tokens and sorts/dedups
    assert normalize_tags(["Prod", "bastion", "http", "host", "eu-west", "bad tag!", "prod"]) == (
        "bastion",
        "eu-west",
        "prod",
    )
    assert normalize_tags('["dmz", "bastion"]') == ("bastion", "dmz")

    # Selectors accept both surface tokens (http/host) and custom tags
    assert normalize_target_selectors(["bastion", "prod"]) == ("bastion", "prod")
    assert normalize_target_selectors(["http", "bastion"]) == ("bastion", "http")
    # Both surfaces together collapses to global fleet-wide ()
    assert normalize_target_selectors(["http", "host", "bastion"]) == ()

    # OR matching semantics: {surface} U node.tags intersects target_selectors
    assert selectors_match_node([], surface="http", node_tags=[]) is True
    assert selectors_match_node([], surface="host", node_tags=["prod"]) is True
    assert selectors_match_node(["bastion"], surface="host", node_tags=["bastion", "prod"]) is True
    assert selectors_match_node(["bastion"], surface="host", node_tags=["prod"]) is False
    assert selectors_match_node(["bastion"], surface="http", node_tags=["bastion"]) is True
    assert selectors_match_node(["http", "bastion"], surface="host", node_tags=["bastion"]) is True
    assert selectors_match_node(["http", "bastion"], surface="host", node_tags=["prod"]) is False
    assert selectors_match_node(["http", "bastion"], surface="http", node_tags=[]) is True

    # Monotonic union with custom tags
    assert _merge_target_engines(["bastion"], ["prod"]) == ("bastion", "prod")
    assert _merge_target_engines(["bastion"], []) == ()
    assert _targets_cover(["bastion", "prod"], ["bastion"]) is True
    assert _targets_cover(["bastion"], ["bastion", "prod"]) is False

    # YAML CRD supports targetTags + challenge on custom tags (only rejects host-only)
    yaml_text = """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: prod-rate-challenge
spec:
  displayName: Prod Rate Challenge
  sourceEngines: ["http"]
  targetTags: ["prod", "eu-west"]
  kind: rate_flood
  action: challenge
  threshold: 100
  windowSec: 60
  banDurationSec: 3600
"""
    parsed = load_and_validate_yaml(yaml_text)
    sc = parsed["scenarios"][0]
    assert sc["target_engines"] == ["eu-west", "prod"]
    assert sc["action"] == "challenge"

    exported = dump_scenario_yaml(
        {
            **sc,
            "source_engines_json": json.dumps(sc["source_engines"]),
            "target_engines_json": json.dumps(sc["target_engines"]),
            "match_json": "{}",
            "methods_json": "[]",
            "include_hosts_json": "[]",
            "exclude_hosts_json": "[]",
            "include_paths_json": "[]",
            "exclude_paths_json": "[]",
            "include_countries_json": "[]",
            "exclude_countries_json": "[]",
            "include_asns_json": "[]",
            "exclude_asns_json": "[]",
            "include_cidrs_json": "[]",
            "exclude_cidrs_json": "[]",
        }
    )
    assert "targetTags:" in exported
    reparsed = load_and_validate_yaml(exported)
    assert reparsed["scenarios"][0]["target_engines"] == ["eu-west", "prod"]
    assert hasattr(Node, "tags_json")


def test_engine_roles_and_capability_resolution():
    from fairway.engines import (
        capability_chips,
        format_service_label,
        normalize_node_role,
        resolve_node_capabilities,
    )

    assert normalize_node_role(None, engine_type="caddy") == "hybrid"
    assert normalize_node_role("ENFORCER", engine_type="cloudflare") == "enforcer"
    assert normalize_node_role("sensor", engine_type="host") == "sensor"
    assert normalize_node_role("invalid", engine_type="caddy") == "hybrid"

    caddy_caps = resolve_node_capabilities({}, engine_type="caddy", role="hybrid")
    assert caddy_caps["surface"] == "http"
    assert caddy_caps["can_collect"] is True
    assert caddy_caps["can_enforce"] is True
    assert caddy_caps["uses_full_snapshot"] is True
    assert "http" in capability_chips(caddy_caps)

    sensor_caps = resolve_node_capabilities(
        {"collectors": ["sshd", "mail"]}, engine_type="host", role="sensor"
    )
    assert sensor_caps["can_collect"] is True
    assert sensor_caps["can_enforce"] is False
    assert not sensor_caps["enforcer"]
    assert capability_chips(sensor_caps) == ["mail", "ssh"]

    cf_caps = resolve_node_capabilities(
        {"surface": "http", "sync_mode": "stream"}, engine_type="cloudflare", role="enforcer"
    )
    assert cf_caps["can_collect"] is False
    assert cf_caps["can_enforce"] is True
    assert cf_caps["surface"] == "http"
    assert cf_caps["sync_mode"] == "stream"
    assert cf_caps["uses_full_snapshot"] is False
    assert "cloudflare" in capability_chips(cf_caps)
    assert "stream" in capability_chips(cf_caps)

    assert format_service_label("http") == "HTTP"
    assert format_service_label("ssh") == "SSH"
    assert format_service_label("mail") == "Mail"
    assert format_service_label("vpn_wg") == "Vpn Wg"


def test_generalized_behavioral_engine_distinct_attr_and_wildcard_events():
    class _DummyRedis:
        def register_script(self, _src):
            return None

    eng = BehavioralEngine(db=None, cache=None, redis_store=_DummyRedis())

    yaml_text = """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: postfix-recipient-spray
spec:
  displayName: Postfix Recipient Spray
  category: mail
  sourceEngines: ["mail"]
  kind: custom
  groupBy: ip
  metric: distinct_attr:recipient
  threshold: 5
  windowSec: 300
  action: ban
  banDurationSec: 3600
  match:
    eventTypes: ["mail.*"]
    services: ["postfix"]
"""
    parsed = load_and_validate_yaml(yaml_text)
    sc = parsed["scenarios"][0]
    assert sc["source_engines"] == ["mail"]
    assert sc["metric"] == "distinct_attr:recipient"

    sc_eval = {**sc, "enabled": True, "ignore_static_assets": False}
    ev_match = {
        "engine": "mail",
        "event_type": "mail.auth_failed",
        "ip": "203.0.113.88",
        "service": "postfix",
        "attributes": {"recipient": "alice@example.com"},
    }
    ev_other = {
        "engine": "ssh",
        "event_type": "ssh.auth_failed",
        "ip": "203.0.113.88",
        "service": "sshd",
        "attributes": {},
    }
    assert eng._scenario_matches_scope(sc_eval, ev_match, server_now=1700000000, static=False) is True
    assert eng._scenario_matches_event(sc_eval, ev_match, static=False) is True
    assert eng._scenario_matches_scope(sc_eval, ev_other, server_now=1700000000, static=False) is False

    summary = summarize_scenario(sc)
    assert "recipient" in summary
    assert "5" in summary

    exported = dump_scenario_yaml(
        {
            **sc,
            "source_engines_json": json.dumps(sc["source_engines"]),
            "target_engines_json": json.dumps(sc["target_engines"]),
            "match_json": json.dumps(sc["match"]),
            "methods_json": "[]",
            "include_hosts_json": "[]",
            "exclude_hosts_json": "[]",
            "include_paths_json": "[]",
            "exclude_paths_json": "[]",
            "include_countries_json": "[]",
            "exclude_countries_json": "[]",
            "include_asns_json": "[]",
            "exclude_asns_json": "[]",
            "include_cidrs_json": "[]",
            "exclude_cidrs_json": "[]",
        }
    )
    reparsed = load_and_validate_yaml(exported)
    assert reparsed["scenarios"][0]["source_engines"] == ["mail"]
    assert reparsed["scenarios"][0]["metric"] == "distinct_attr:recipient"



