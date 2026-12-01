"""Tests for YAML seed, export, and import round-trip."""

import pytest
from sarissa.yaml_io import export_yaml, import_yaml


def test_yaml_export_import_roundtrip(sarissa_ctx):
    db = sarissa_ctx["db"]
    cache = sarissa_ctx["cache"]

    exported = export_yaml(db)
    assert "spamhaus_drop_v4" in exported
    assert "rule_env_probe" in exported
    assert "http_404_probing" in exported
    assert "127.0.0.1/32" in exported

    counts = import_yaml(db, exported, cache=cache, replace=True)
    assert counts["blocklists"] == 8
    assert counts["url_rules"] == 4
    assert counts["scenarios"] == 5
    assert counts["allowlists"] == 5

    # Re-exporting produces identical YAML
    assert export_yaml(db) == exported


def test_yaml_validation_rejects_bad_regex_and_cidr(sarissa_ctx):
    db = sarissa_ctx["db"]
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
