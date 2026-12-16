"""Tests for CIDR interval subtraction and direct firewalld D-Bus enforcer (mocked client)."""

from __future__ import annotations

import ipaddress

from fairway_agent.enforcers import compile_enforcer_entries
from fairway_agent.enforcers.firewalld import FirewalldEnforcer
from fairway_agent.config import EnforcerConfig


class FakeIPSetSettings:
    def __init__(self):
        self.ipset_type = ""
        self.short = ""
        self.desc = ""
        self.options: dict[str, str] = {}

    def setType(self, t: str) -> None:
        self.ipset_type = t

    def setShort(self, s: str) -> None:
        self.short = s

    def setDescription(self, d: str) -> None:
        self.desc = d

    def addOption(self, k: str, v: str) -> None:
        self.options[k] = v


class FakeZoneSettings:
    def __init__(self, sources: list[str] | None = None):
        self._sources = list(sources or [])

    def getSources(self) -> list[str]:
        return list(self._sources)

    def addSource(self, src: str) -> None:
        if src not in self._sources:
            self._sources.append(src)

    def removeSource(self, src: str) -> None:
        if src in self._sources:
            self._sources.remove(src)


class FakeZoneObj:
    def __init__(self, settings: FakeZoneSettings):
        self.settings = settings
        self.updates = 0

    def getSettings(self) -> FakeZoneSettings:
        return self.settings

    def update(self, settings: FakeZoneSettings) -> None:
        self.settings = settings
        self.updates += 1


class FakePermIPSet:
    def __init__(self, name: str, parent: "FakeFirewallConfig"):
        self.name = name
        self.parent = parent

    def remove(self) -> None:
        self.parent.perm_ipsets.pop(self.name, None)


class FakeFirewallConfig:
    def __init__(self):
        self.perm_ipsets: dict[str, FakeIPSetSettings] = {}
        self.zones: dict[str, FakeZoneObj] = {"drop": FakeZoneObj(FakeZoneSettings())}

    def getIPSetNames(self) -> list[str]:
        return list(self.perm_ipsets.keys())

    def addIPSet(self, name: str, settings: FakeIPSetSettings) -> None:
        self.perm_ipsets[name] = settings

    def getIPSetByName(self, name: str) -> FakePermIPSet:
        return FakePermIPSet(name, self)

    def getZoneByName(self, name: str) -> FakeZoneObj:
        return self.zones[name]


class FakeFirewallClient:
    def __init__(self):
        self._cfg = FakeFirewallConfig()
        self.runtime_ipsets: dict[str, list[str]] = {}
        self.runtime_zone_sources: dict[str, set[str]] = {"drop": set()}
        self.reload_count = 0
        self.callbacks: dict[str, list] = {}

    def config(self) -> FakeFirewallConfig:
        return self._cfg

    def getIPSets(self) -> list[str]:
        return list(self.runtime_ipsets.keys())

    def reload(self) -> None:
        self.reload_count += 1
        # Simulate firewalld reload: runtime ipsets mirror permanent ipsets (entries reset empty!)
        self.runtime_ipsets = {name: [] for name in self._cfg.perm_ipsets}
        self.runtime_zone_sources["drop"] = set(self._cfg.zones["drop"].settings.getSources())

    def querySource(self, zone: str, src: str) -> bool:
        return src in self.runtime_zone_sources.get(zone, set())

    def addSource(self, zone: str, src: str) -> None:
        self.runtime_zone_sources.setdefault(zone, set()).add(src)

    def setEntries(self, ipset: str, entries: list[str]) -> None:
        assert ipset in self.runtime_ipsets, f"Runtime ipset {ipset} missing"
        self.runtime_ipsets[ipset] = list(entries)

    def connect(self, signal_name: str, callback) -> None:
        self.callbacks.setdefault(signal_name, []).append(callback)

    def emit(self, signal_name: str) -> None:
        for cb in self.callbacks.get(signal_name, []):
            cb()


def test_compile_enforcer_entries_subtracts_local_and_central_allowlist():
    payload = {
        "allowlist": ["198.51.100.10"],
        "decisions": {
            "ips": ["127.0.0.1", "203.0.113.5", "2001:db8::9", "::1"],
            "cidrs": ["198.51.100.0/24", "10.0.0.0/24"],
        },
    }
    v4, v6 = compile_enforcer_entries(
        payload,
        local_allowlist=["127.0.0.0/8", "::1/128", "10.0.0.0/24"],
    )
    # Loopback and local 10.0.0.0/24 must be completely excluded
    v4_nets = [ipaddress.ip_network(e, strict=False) for e in v4]
    assert not any(ipaddress.ip_address("127.0.0.1") in n for n in v4_nets)
    assert not any(ipaddress.ip_address("10.0.0.5") in n for n in v4_nets)
    assert not any(ipaddress.ip_address("198.51.100.10") in n for n in v4_nets)
    # Neighboring IPs in 198.51.100.0/24 and 203.0.113.5 remain blocked
    assert any(ipaddress.ip_address("198.51.100.11") in n for n in v4_nets)
    assert any(ipaddress.ip_address("203.0.113.5") in n for n in v4_nets)

    v6_nets = [ipaddress.ip_network(e, strict=False) for e in v6]
    assert not any(ipaddress.ip_address("::1") in n for n in v6_nets)
    assert any(ipaddress.ip_address("2001:db8::9") in n for n in v6_nets)


def test_firewalld_enforcer_setup_apply_reload_recovery_clear_and_flush():
    fake_fw = FakeFirewallClient()
    cfg = EnforcerConfig(backend="firewalld", ipset_v4="fairway_v4", ipset_v6="fairway_v6", zone="drop", maxelem=250000)
    enforcer = FirewalldEnforcer(
        cfg,
        client_factory=lambda: fake_fw,
        ipset_settings_factory=FakeIPSetSettings,
        enable_signal_loop=False,
    )

    # First setup creates permanent sets, binds drop zone sources, and reloads once
    enforcer.setup()
    assert set(fake_fw.config().perm_ipsets.keys()) == {"fairway_v4", "fairway_v6"}
    assert fake_fw.config().perm_ipsets["fairway_v4"].options == {"family": "inet", "maxelem": "250000"}
    assert fake_fw.config().perm_ipsets["fairway_v6"].options == {"family": "inet6", "maxelem": "250000"}
    assert set(fake_fw.config().zones["drop"].settings.getSources()) == {"ipset:fairway_v4", "ipset:fairway_v6"}
    assert fake_fw.reload_count == 1

    # Second setup is idempotent (no unnecessary reload!)
    enforcer.setup()
    assert fake_fw.reload_count == 1

    # Apply entries
    enforcer.apply(["203.0.113.5", "198.51.100.0/24"], ["2001:db8::1"])
    assert fake_fw.runtime_ipsets["fairway_v4"] == ["203.0.113.5", "198.51.100.0/24"]
    assert fake_fw.runtime_ipsets["fairway_v6"] == ["2001:db8::1"]

    # Simulate external `firewall-cmd --reload` wiping runtime ipsets + emitting signal
    fake_fw.reload()
    assert fake_fw.runtime_ipsets["fairway_v4"] == []
    enforcer._on_firewalld_reloaded()
    assert fake_fw.runtime_ipsets["fairway_v4"] == ["203.0.113.5", "198.51.100.0/24"]
    assert fake_fw.runtime_ipsets["fairway_v6"] == ["2001:db8::1"]

    # Dry-run kill-switch empties runtime sets immediately & stays empty across reload
    enforcer.clear_runtime()
    assert fake_fw.runtime_ipsets["fairway_v4"] == []
    assert fake_fw.runtime_ipsets["fairway_v6"] == []
    fake_fw.reload()
    enforcer._on_firewalld_reloaded()
    assert fake_fw.runtime_ipsets["fairway_v4"] == []

    # Full flush (RPM uninstall / flush-enforcer) removes permanent zone sources and ipsets
    enforcer.flush()
    assert fake_fw.config().perm_ipsets == {}
    assert fake_fw.config().zones["drop"].settings.getSources() == []
