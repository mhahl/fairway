"""Tests for YAML seed, export, and import round-trip."""

import pytest
from fairway.yaml_io import export_yaml, import_yaml


def test_yaml_export_import_roundtrip(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    exported = export_yaml(db)
    assert "spamhaus_drop_v4" in exported
    assert "rule_env_probe" in exported
    assert "http_404_probing" in exported
    assert "http_pow_abuse" in exported
    assert "127.0.0.1/32" in exported

    counts = import_yaml(db, exported, cache=cache, replace=True)
    assert counts["blocklists"] >= 8
    assert counts["url_rules"] >= 20
    assert counts["scenarios"] >= 6
    assert counts["allowlists"] == 5
    assert counts["pow_policies"] >= 3

    # Re-exporting produces identical YAML
    assert export_yaml(db) == exported


def test_yaml_validation_rejects_bad_regex_and_cidr(fairway_ctx):
    db = fairway_ctx["db"]
    bad_regex_yaml = """
version: 1
url_rules:
  - id: bad_re
    name: Bad Regex
    target: query
    match_type: regex
    patterns: ["[unclosed("]
"""
    with pytest.raises(Exception):
        import_yaml(db, bad_regex_yaml)

    bad_cidr_yaml = """
version: 1
allowlists:
  - cidr: not-a-cidr
    kind: allow
"""
    with pytest.raises(ValueError):
        import_yaml(db, bad_cidr_yaml)


def test_re2_regex_compatibility_validation():
    from fairway.yaml_io import validate_re2_regex

    # Valid RE2 patterns (including non-capturing groups, flags, lazy quantifiers, char classes)
    valid = [
        r"(?i)(union\s+(all\s+)?select|sleep\(\d+\)|benchmark\(|<script\b|\$\{jndi:)",
        r"(?:foo|bar)+?",
        r"[a-z+?*1-9]+",
        r"\\1literal",
        r"\}+",
    ]
    for pat in valid:
        validate_re2_regex(pat)

    # Unsupported PCRE/Python-only constructs rejected for Go RE2 compatibility
    invalid = [
        r"(?=admin)",
        r"(?!healthz)",
        r"(?<=user=)admin",
        r"(?<!ok)fail",
        r"(foo)\1",
        r"(?P<x>foo)(?P=x)",
        r"(?>abc)",
        r"a++",
        r"a*+",
        r"a?+",
        r"a{1,3}+",
    ]
    for pat in invalid:
        with pytest.raises(ValueError):
            validate_re2_regex(pat)


def test_yaml_header_methods_and_preset_packs(fairway_ctx):
    from fairway.yaml_io import default_presets_dir, install_preset_pack, list_preset_packs

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    # Header target without header_name fails validation
    with pytest.raises(ValueError):
        import_yaml(
            db,
            """
version: 1
url_rules:
  - id: bad_hdr
    name: Missing Header Name
    target: header
    match_type: contains_ci
    patterns: ["evil"]
""",
        )

    # Invalid HTTP method fails validation
    with pytest.raises(ValueError):
        import_yaml(
            db,
            """
version: 1
url_rules:
  - id: bad_method
    name: Bad Method
    target: path
    match_type: prefix
    patterns: ["/admin"]
    methods: ["BOGUS"]
""",
        )

    # Discover and install all curated preset packs cleanly
    presets_dir = default_presets_dir(fairway_ctx["config"].seed_file)
    packs = list_preset_packs(presets_dir, db=db)
    assert len(packs) >= 4
    for p in packs:
        assert p["installed"] is False
        name, counts = install_preset_pack(db, presets_dir, p["id"], cache=cache)
        assert name
        assert counts["url_rules"] + counts["scenarios"] >= 1

    packs_after = list_preset_packs(presets_dir, db=db)
    assert all(p["installed"] for p in packs_after)

    # Round-trip export/import preserves headerName, methods, includeHosts, excludePaths in CRD format
    exported = export_yaml(db)
    assert "kind: FairwayURLRule" in exported
    assert "kind: FairwayScenario" in exported
    assert "headerName: Referer" in exported
    assert "methods:" in exported
    assert "excludePaths:" in exported
    import_yaml(db, exported, cache=cache, replace=True)
    assert export_yaml(db) == exported


def test_crd_yaml_formats_and_tier1_scenario_roundtrip(fairway_ctx):
    from fairway.models import Scenario, URLRule
    from fairway.yaml_io import (
        dump_scenario_yaml,
        dump_url_rule_yaml,
        export_rules_yaml,
        upsert_scenario_from_yaml,
    )

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    crd_multi = """
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: crd-test-rule
  labels:
    fairway.io/category: custom
spec:
  displayName: CRD Test Rule
  target: path
  matchType: prefix
  patterns: ["/crd-trap"]
  action: instant_ban
  banDurationSec: 3600
  enabled: true
  dryRun: false
---
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: crd-custom-detector
  labels:
    fairway.io/category: api_abuse
spec:
  displayName: CRD Custom Param Fuzzer
  kind: custom
  groupBy: subnet
  metric: distinct_queries
  threshold: 12
  windowSec: 120
  ignoreStaticAssets: true
  match:
    methods: ["GET"]
    includePaths: ["/api/"]
    statuses: [400, 404, "5xx"]
    queryRegex: "(?i)page="
    minLatencyMs: 250
  includeCountries: ["AU"]
  excludeAsns: ["AS13335"]
  action: challenge
  challengeDifficulty: 5
  banDurationSec: 3600
  cooldownSec: 60
  enabled: true
  dryRun: true
"""
    counts = import_yaml(db, crd_multi, cache=cache, replace=False, sections={"url_rules", "scenarios"})
    assert counts["url_rules"] == 1
    assert counts["scenarios"] == 1

    with db.fairway_session() as session:
        r = session.get(URLRule, "crd-test-rule")
        assert r is not None and r.name == "CRD Test Rule"
        sc = session.get(Scenario, "crd-custom-detector")
        assert sc is not None
        assert sc.kind == "custom"
        assert sc.group_by == "subnet"
        assert sc.metric == "distinct_queries"
        assert sc.cooldown_sec == 60
        assert "FairwayURLRule" in dump_url_rule_yaml(r)
        assert "FairwayScenario" in dump_scenario_yaml(sc)

    rules_yaml = export_rules_yaml(db)
    assert "kind: FairwayURLRule" in rules_yaml
    assert "kind: FairwayScenario" in rules_yaml
    import_yaml(db, rules_yaml, cache=cache, replace=True, sections={"url_rules", "scenarios"})
    assert export_rules_yaml(db) == rules_yaml

    # Single FairwayScenario CRD with metric=ratio requires match.numerator
    with pytest.raises(ValueError, match="numerator"):
        upsert_scenario_from_yaml(
            db,
            """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: bad-ratio
spec:
  displayName: Bad Ratio
  kind: custom
  metric: ratio
  threshold: 10
  windowSec: 60
""",
        )


def test_blocklist_yaml_formats_geo_and_catalog(fairway_ctx):
    from fairway.yaml_io import (
        default_catalog_path,
        export_blocklists_yaml,
        install_catalog_feed,
        list_blocklist_catalog,
        upsert_blocklist_from_yaml,
    )

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    # Upsert single GeoIP + authenticated JSON feed via YAML
    upsert_blocklist_from_yaml(
        db,
        """
blocklists:
  - id: bl_json_auth
    name: Auth JSON Feed
    kind: http
    url: https://feeds.example.test/list.json
    format: json
    auth_header: "Key: test-key"
    enabled: true
    refresh_minutes: 30
    min_score: 75
  - id: bl_geo_ru
    name: Geo Country Block
    kind: geo_country
    url: "ru, kp"
    enabled: true
    refresh_minutes: 1440
""",
        cache=cache,
    )
    # Default YAML export must NOT leak plaintext auth_header secrets
    bl_yaml = export_blocklists_yaml(db)
    assert "format: json" in bl_yaml
    assert "test-key" not in bl_yaml
    assert "kind: geo_country" in bl_yaml
    assert "url: RU,KP" in bl_yaml

    # Opt-in include_secrets=True exports auth_header when explicitly requested
    bl_yaml_secrets = export_blocklists_yaml(db, include_secrets=True)
    assert "test-key" in bl_yaml_secrets

    # Re-importing the sanitized YAML (with replace=True) preserves auth_header when origin matches
    from fairway.models import Blocklist
    from fairway.yaml_io import import_yaml

    import_yaml(db, bl_yaml, cache=cache, replace=True, sections={"blocklists"})
    with db.fairway_session() as session:
        bl_row = session.get(Blocklist, "bl_json_auth")
        assert bl_row is not None
        assert bl_row.auth_header == "Key: test-key"

    # Changing feed URL origin without supplying auth_header drops stored credential
    bl_yaml_moved = bl_yaml.replace("https://feeds.example.test/list.json", "https://attacker.example.org/list.json")
    import_yaml(db, bl_yaml_moved, cache=cache, replace=True, sections={"blocklists"})
    with db.fairway_session() as session:
        bl_row2 = session.get(Blocklist, "bl_json_auth")
        assert bl_row2 is not None
        assert bl_row2.auth_header == ""

    # Curated catalog discovery + install
    cat_path = default_catalog_path(fairway_ctx["config"].seed_file)
    items = list_blocklist_catalog(cat_path, db=db)
    assert len(items) >= 5
    first = items[0]
    assert first["installed"] is False
    fid, fname = install_catalog_feed(db, cat_path, first["id"], cache=cache)
    assert fid == first["id"] and fname == first["name"]
    items_after = list_blocklist_catalog(cat_path, db=db)
    assert next(i for i in items_after if i["id"] == fid)["installed"] is True


def test_yaml_rejects_blocked_proxy_auth_headers(fairway_ctx):
    db = fairway_ctx["db"]
    for bad_hdr in (
        "X-Forwarded-Email: admin@example.com",
        "X-Auth-Request-User: root",
        "Host: 127.0.0.1:5001",
        "Cookie: _oauth2_proxy=secret",
    ):
        bad_yaml = f"""
version: 1
blocklists:
  - id: bad_auth_hdr
    name: Bad Auth Header
    kind: http
    url: https://feeds.example.test/list.txt
    auth_header: "{bad_hdr}"
"""
        with pytest.raises(ValueError, match="Disallowed"):
            import_yaml(db, bad_yaml)
