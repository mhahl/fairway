# Fairway Host Engine & Firewall Enforcer Guide (`fairway-agent`)

`fairway-agent` is a pure Python 3.12+ (zero third-party PyPI dependencies) Linux daemon packaged as a `noarch` RPM for **RHEL 10 / AlmaLinux 10 / Fedora**. It connects Linux servers to `fairway-central` for host intrusion detection (OpenSSH and declarative `regex_log` parsers) and kernel-level IP/CIDR blocking (`firewalld` D-Bus ipsets or native atomic `nftables`).

---

## 1. Roles

Choose the role that fits each Linux host:

| Role | Collects Host Logs | Enforces Firewall Bans | Sync Endpoint | Best For |
|---|---|---|---|---|
| `hybrid` *(default)* | Yes (`sshd`, `regex_log`) | Yes (`firewalld` / `nftables`) | `GET /api/v1/sync?scope=decisions` | Bastions, app servers, general Linux VMs |
| `enforcer` | No | Yes (`firewalld` / `nftables`) | `GET /api/v1/enforcer/decisions` (incremental delta stream) | Perimeter firewalls, jump boxes, hosts that only enforce fleet decisions |
| `sensor` | Yes (`sshd`, `regex_log`) | No | `POST /api/v1/security-events` | Log collectors or hosts where firewall changes are managed externally |

---

## 2. Installation (RHEL 10 / AlmaLinux 10 / Fedora)

Download the latest `noarch` RPM from GitHub Releases and verify its checksum against `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS --ignore-missing
sudo dnf install ./fairway-agent-1.0.0-1.*.noarch.rpm
```

The package creates:
- System user & group `fairway` (via `/usr/lib/sysusers.d/fairway-agent.conf`)
- Hardened unprivileged systemd unit (`/usr/lib/systemd/system/fairway-agent.service`, disabled by default)
- Config file `/etc/fairway/config.toml` (`0640 root:fairway`) and state directory `/var/lib/fairway` (`0750 fairway:fairway`)
- Polkit rule `/usr/share/polkit-1/rules.d/50-fairway-agent.rules` authorizing the `fairway` user to manage `firewalld` ipsets over D-Bus
- Opt-in `nftables` systemd drop-in template at `/usr/share/doc/fairway-agent/10-nftables.conf`

---

## 3. Enrollment & Configuration

Open **Security Engines → Enroll Engine → Linux Host (`fairway-agent`)** in the Fairway Web Console to generate copy-paste commands for either enrollment mode.

### Option A: Fleet Enrollment Token (`hybrid` or `sensor`)

Uses the shared `FAIRWAY_ENROLL_TOKEN` to auto-enroll on first boot and persist a per-host `sk_node_...` credential in `/var/lib/fairway/credentials.json` (`0600`):

```bash
sudo fairway-agent init \
  --url https://fairway.example.com \
  --token enr_your_fleet_token \
  --role hybrid \
  --backend firewalld \
  --tag prod \
  --tag ssh-bastion \
  --allow 10.0.0.0/8 \
  --verify-enroll

sudo systemctl enable --now fairway-agent
```

### Option B: Pre-Provisioned Static Enforcer Key (`enforcer`)

Create a standalone enforcer in the Console (**Security Engines → Enroll Engine → Linux Host → Enforcer-only** or `POST /api/v1/enforcers`) to receive a one-time `sk_node_...` API key (no fleet enrollment token required on the host):

```bash
sudo fairway-agent init \
  --url https://fairway.example.com \
  --api-key sk_node_your_preprovisioned_key \
  --role enforcer \
  --backend firewalld \
  --tag dmz \
  --allow 10.0.0.0/8

sudo systemctl enable --now fairway-agent
```

> **Tip:** Always pass `--allow <management-cidr>` (repeatable) so your SSH jump host / VPN range is written to `local_allowlist` and can never be locked out by a firewall rule.

---

## 4. Firewall Backends

### `firewalld` *(Default, Unprivileged)*

- Manages `fairway_v4` (`hash:net`, IPv4) and `fairway_v6` (`hash:net`, IPv6) ipsets bound to the `drop` zone over D-Bus.
- Runs completely unprivileged (`CapabilityBoundingSet=`, `NoNewPrivileges=yes`, SELinux Enforcing compatible) via `/usr/share/polkit-1/rules.d/50-fairway-agent.rules`.
- Automatically detects `firewall-cmd --reload` and reconciles ipsets and zone bindings on the next sync cycle.

Verify live sets:
```bash
sudo firewall-cmd --info-ipset=fairway_v4
sudo firewall-cmd --info-ipset=fairway_v6
sudo firewall-cmd --zone=drop --list-sources
```

### `nftables` *(Opt-In Native Atomic Sets)*

For hosts using raw `nftables` instead of `firewalld`, select `--backend nftables` and install the packaged systemd drop-in (which grants only `CAP_NET_ADMIN` + `AF_NETLINK` while keeping all other systemd hardening intact):

```bash
sudo install -D -m 0644 \
  /usr/share/doc/fairway-agent/10-nftables.conf \
  /etc/systemd/system/fairway-agent.service.d/10-nftables.conf
sudo systemctl daemon-reload
sudo systemctl enable --now fairway-agent
```

`fairway-agent` creates an isolated `inet fairway` table with atomic `nft -f -` set updates (`fairway_v4`, `fairway_v6`) and a configurable `input` hook chain (`priority = -10` by default). It never touches your existing `nftables` tables.

Verify live table:
```bash
sudo nft list table inet fairway
```

### `noop` *(Dry-Run / Container Testing)*

Select `--backend noop` to validate enrollment, telemetry collection, and delta sync without modifying host firewall rules (used by `docker compose --profile agent up`).

---

## 5. Collectors & Custom `regex_log` Parsers

By default (`hybrid` and `sensor`), `fairway-agent` tails OpenSSH (`sshd` / `sshd-session`) from `journald` (or `/var/log/secure` when `source = "file"`).

You can add any number of declarative `[[collectors.regex_log]]` entries in `/etc/fairway/config.toml` to monitor additional Linux services (Postfix, Dovecot, Nginx, WireGuard, custom daemons) without writing Python:

```toml
[[collectors.regex_log]]
name = "postfix-sasl"
service = "postfix"
source = "journald"               # or "file" with log_path = "/var/log/maillog"
units = ["postfix.service"]
event_type = "mail.auth_failed"
pattern = 'warning: \S+\[(?P<ip>[0-9a-fA-F:.]+)\]: SASL \S+ authentication failed(?:: (?P<username>\S+))?'
```

Every `regex_log` pattern must define a named `(?P<ip>...)` capture group (optional `(?P<username>...)` and extra named groups become structured event attributes usable in `FairwayScenario` rules via `match.eventTypes`, `match.services`, and `metric: distinct_attr:<field>`).

Test OpenSSH parsing offline before enabling:
```bash
journalctl -u sshd -n 100 --no-pager | fairway-agent test-log
```

---

## 6. Engine Tags & Targeted Enforcement

Assign tags at init time (`--tag prod --tag ssh-bastion`) or manage them centrally in **Security Engines** (or `PUT /api/v1/nodes/{id}/tags`):

- **Untagged blocklists/decisions (`target_tags = []`)** apply to all eligible engines.
- **Tagged blocklists/decisions** apply only to engines matching at least one target tag (OR semantics).
- To opt a host out of bulk threat-intel blocklists while still enforcing behavioral/manual bans, set `enforce_blocklists = false` under `[enforcer]` (or pass `--no-blocklists` to `fairway-agent init`).

---

## 7. Operations & Troubleshooting

| Task | Command |
|---|---|
| Validate config & resolved paths | `sudo fairway-agent check-config --config /etc/fairway/config.toml` |
| Run a single sync + flush pass | `sudo -u fairway fairway-agent run --config /etc/fairway/config.toml --once` |
| Follow daemon logs | `journalctl -u fairway-agent -f` |
| Remove Fairway ipsets / nftables table | `sudo fairway-agent flush-enforcer --config /etc/fairway/config.toml` |
| Inspect SELinux denials (if any) | `sudo ausearch -m avc -ts recent -c fairway-agent` |

When the RPM is uninstalled (`dnf remove fairway-agent`), the `%preun` scriptlet automatically runs `fairway-agent flush-enforcer` to remove Fairway ipsets or the `inet fairway` nftables table cleanly.
