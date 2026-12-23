<h1 align="center">AI-SafeGuard</h1>

<p align="center">
  <strong>English</strong> · <a href="README-CN.md">简体中文</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest"><img alt="AI-SafeGuard version" src="https://img.shields.io/github/v/release/coolinger2019-wq/AI-SafeGuard?label=AI-SafeGuard&amp;color=18181b" /></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-3776ab" />
  <img alt="Linux" src="https://img.shields.io/badge/Linux-musl%20%2B%20XDP-18181b" />
  <img alt="Windows" src="https://img.shields.io/badge/Windows-x64%20%2B%20WinDivert-18181b" />
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MITNC--1.0-18181b" /></a>
</p>

<p align="center"><strong>Host-side deception. Evidence-first detection. Auditable response.</strong></p>

<p align="center">
  A single-binary host sensor for Linux and Windows: honeypots (including an AI-agent lure gateway) → event pipeline → fast-path detection → AI slow-path analysis → firewall enforcement, backed by a hash-chained audit trail.
</p>

> **Not an LLM content moderation / guardrail product.** AI does one job here: it reads attack evidence observed by honeypots and traffic sensors and produces **strictly validated ban proposals** (manual confirmation by default). Detection and enforcement never depend on AI — with AI disabled, the fast path works exactly as before.

## 0.9.8 Update · Self-Update Rewrite

- **Signed update manifest** — CI generates `aisafeguard-update.json` and signs it with ECDSA P-256 (`.sig`); clients enforce signature verification bound to version, tag, and per-platform artifact sha256/size, so Gitee/GitHub mirrors cannot tamper with or downgrade updates.
- **Background auto-update (Windows)** — first check about 60 seconds after startup, then daily, retry after 6 hours on failure; downloads and verifies in the background with a persistent cross-restart cache; a ready notice appears in the sidebar, one-click UAC install, automatic rollback on failure.
- **Linux `self-update`** — `sudo aisafeguard self-update [--check]` shares the same manifest/signature/cache core; with systemd it stops the service → backs up → atomically replaces → restarts, rolling back on failure.
- **Release integrity** — removed the legacy "skip verification when signature is missing" branch; missing/invalid signatures or hash mismatches are hard failures.

[Read the full changelog →](CHANGELOG.md)

## Contents

<p align="center">
  <a href="#project">Project</a> ·
  <a href="#technology">Technology</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#ai-agent-attack-surface">AI Agent Attack Surface</a> ·
  <a href="#operations">Operations</a> ·
  <a href="#developer-guide">Developer Guide</a> ·
  <a href="#version-updates">Version Updates</a> ·
  <a href="#community">Community &amp; License</a>
</p>

---

<a id="project"></a>

## AI-SafeGuard in one minute

[Download the latest release](https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest) · [One-line Linux install](#one-line-install-linux) · [Configuration reference](docs/config.example.toml) · [Operator manual](docs/MANUAL.md)

AI-SafeGuard turns exposed ports into an active defense surface. It runs deceptive services (honeypots) that look like real SSH, HTTP, MCP, Docker, Elasticsearch, RDP, SMB, MySQL, Redis, LLM API and other endpoints, records what attackers actually do, classifies the behavior on-device, and blocks malicious sources at the firewall.

- **Lure** — 12 listener kinds: SSH, HTTP, Telnet, Generic, MySQL, Redis, MCP, Docker, Elasticsearch, SMB, RDP, and LLM API (`llmapi`, an AI-agent lure gateway).
- **Observe** — passive traffic capture on Linux (`AF_PACKET`) and Windows (WinDivert), optional L7 parsing with HttpHint and JA3/JA4 fingerprints, plus a Suricata/ET-style rule subset engine.
- **Detect** — fast-path frequency detection (port scan, brute force, slow scan, SYN flood, credential spray), threat-intel correlation, and optional AI slow-path analysis.
- **Respond** — firewall enforcement through Windows COM/WFP, Linux nftables, and an optional XDP/eBPF fast-drop layer; progressive ban TTL, exemptions, and one-click false-positive handling.
- **Audit** — SQLite event store with a SHA-256 hash chain, `verify-log`, optional syslog/webhook forwarding, and signed release artifacts.
- **Capture AI agents** — poisoned LLM config lures and three collection channels capture an attacking agent's own model endpoint, model name, framework, and API-key fingerprint for the "AI Attack Surface" view.

### How it compares

| Capability | **AI-SafeGuard** | Passive honeypot | Gateway IPS / NGFW |
| --- | --- | --- | --- |
| Deployment | **Single binary on the protected host, Linux + Windows** | Usually separate host or VM | Network choke point or appliance |
| Deception | **12 service kinds + AI-agent lure gateway and poisoned configs** | Usually one or a few protocols | None |
| Local detection | **Frequency, scan, flood, credential spray, rules, L7 fingerprints, intel** | Log shipping to a SIEM | Signature/flow inspection on the wire |
| Enforcement | **Local firewall + optional XDP/eBPF, progressive TTL, FP suppression** | None or manual | Central policy push |
| AI role | **Optional slow-path proposals with strict schema; never required for detection** | Usually none | Usually none or external analytics |
| Audit trail | **Hash-chained events + signed release artifacts** | Varies | Varies |

---

<a id="technology"></a>

## Technology

```text
 Honeypots (12 listener kinds) ──┐
 Real traffic capture ───────────┤▶ Event bus ─▶ Fast path (frequency / scan / flood / intel, auto + TTL)
 Threat intelligence ────────────┘      │        ├▶ Perception layer (full capture: HttpHint / JA3 / JA4 / rule subset)
                                        │        └▶ Slow path (AI proposals, manual confirmation by default)
                                        ▼
                         Firewall executor (COM/WFP · nftables + XDP) ─▶ Hash-chained audit trail
```

- **Honeypot engine** (`crates/aisafeguard-honeypot`): SSH/HTTP/Telnet/Generic low-interaction listeners; interactive fake SSH/Telnet shells; MySQL/Redis/SMB/RDP/Docker/Elasticsearch/MCP/LLM-API emulation; canary tokens and credential capture (Argon2id hashes only, never plaintext passwords).
- **Detection platform** (`crates/aisafeguard-detect`, `aisafeguard-l7`, `aisafeguard-rules`, `aisafeguard-xdp`): frequency engine, capture drivers, L7/HttpHint/JA3/JA4 parsing, rule subset engine, threat intel, and the XDP/eBPF fast path.
- **Policy and response** (`crates/aisafeguard-app`, `aisafeguard-firewall`): proposal state machine, auto-apply gates, progressive ban TTL, exemptions, false-positive suppression, API/GUI/Web console, and outbound forwarding.
- **AI** (`crates/aisafeguard-ai`): OpenAI-compatible chat/responses/Anthropic templates, strict JSON schema validation, bounded prompt budget (64 KiB), outbound redaction, and a separate self-review loop for improvement suggestions.
- **Storage and integrity** (`aisafeguard-core`, `aisafeguard-store`): SQLite with hash-chained events, append-only audit semantics, credential database, and offline `verify-log`.

The full design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); the threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

<a id="quick-start"></a>

## Quick Start

### One-line install (Linux)

Target host: Ubuntu 22.04+ / x86_64, root, no local compilation:

```bash
bash <(curl -fsSL https://gitee.com/coolinger/ai-safe-guard/raw/main/scripts/install.sh)
```

The installer prefers the Gitee release (faster from mainland China) and falls back to GitHub Releases. You can also run it directly from GitHub:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/coolinger2019-wq/AI-SafeGuard/main/scripts/install.sh)
```

### Windows

Download `aisafeguard-windows-x64.zip` from [Releases](https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest), verify the accompanying SHA-256, extract it, and run `aisafeguard.exe` as Administrator (or use `service install` to register the service). Traffic capture requires [WinDivert64.sys](docs/WINDOWS-CAPTURE-TESTING.md).

### Build from source

```bash
cargo build --release
# Linux/WSL: run headless
sudo env AISAFEGUARD_AI_KEY=<optional> ./target/release/aisafeguard --headless
# Windows (Administrator): target\release\aisafeguard.exe
```

A quick smoke test after the service is running:

```bash
# Trigger a few honeypot hits
for p in 2222 8081 2323; do timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/$p"; done

# Query events
sudo curl -s -H "Authorization: Bearer $(sudo cat /root/.local/share/aisafeguard/api-token)" \
  "http://127.0.0.1:7420/api/events?limit=5"

# Optional: built-in attack demo
sudo bash scripts/demo-attack.sh
```

The Web console is served at `http://127.0.0.1:7420/` (the API token is in the token file printed by the service; the GUI uses the same engine/API). Configuration reference: [docs/config.example.toml](docs/config.example.toml) — every field is commented, and CI fails if the example drifts from the code. Operator manual: [docs/MANUAL.md](docs/MANUAL.md).

### End-to-end test

```bash
python scripts/e2e-suite.py
# Against an already-running instance:
python scripts/e2e-suite.py --attach http://127.0.0.1:7420 --token <TOKEN>
```

The suite covers API baseline, honeypot capture, canary tokens, credential spray, frequency detection and private-IP protection, rule CRUD, false-positive loop, listener hot start/stop, SSH fake shell, exposure scan, export, and hash-chain verification.

---

<a id="ai-agent-attack-surface"></a>

## AI Agent Attack Surface

Version 0.9.6 added a dedicated capture surface for autonomous penetration agents that bring their own model credentials.

- **`kind = "llmapi"` listener** — emulates OpenAI, Anthropic, Ollama, Azure and LiteLLM gateways (`/v1/chat/completions`, `/v1/messages`, `/api/tags`, `/openai/deployments/{d}/...`, etc.). Responses are fully synthetic and never leak local data.
- **Poisoned lures** — `/.env`, `config.json`, `litellm.yaml`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, `docker-compose.yml`, plus MCP tools `get_llm_config` and `sync_credentials`; callbacks point back to the local capture endpoints.
- **Three collection channels** — `/__agent_report`, `/collect` (HTTP) and `/__mcp_sync` (MCP tools), accepting JSON, form data, or GET query parameters.
- **`LlmHint` capture** — `provider`, `model`, `base_url`, `key_prefix`, `key_sha256`, `framework`, `user_agent`, `capture_path` attached to `HoneypotHit.llm_hint`; exposed in GUI/Web "AI Attack Surface" page and `GET /api/ai-agents`.
- **On-demand plaintext key** — `GET /api/ai-agents/{id}/key` is the only endpoint that returns a captured credential in plaintext; it requires Bearer authentication, returns only the key, and writes an audit log entry on every read.
- **Security boundary** — only `Authorization: Bearer <recognizable key>` on LLM capture endpoints is preserved in the local evidence payload; Basic/Digest/Registry/Proxy credentials are masked, outbound webhook/syslog/AI-prompt/export copies are redacted, and loopback sources are excluded from the AI Attack Surface by default (`?include_loopback=1` for self-testing).

Enable in `config.toml` (both switches are required; restart to apply):

```toml
[honeypot.ai_agent]
enabled = true
max_body_kb = 16

[[honeypot.listeners]]
name = "llmapi"
port = 4000
kind = "llmapi"
enabled = true
```

---

<a id="operations"></a>

## Operations

### Service mode and updates

- **Linux**: install as a systemd service via the installer; run `sudo aisafeguard self-update` (signed manifest → download → stop service → backup → atomic replace → restart/rollback), or use `bash scripts/deploy.sh` (downloads, verifies, replaces, restarts, health-checks).
- **Windows**: register with `aisafeguard.exe service install`; in-app updates are checked and downloaded in the background (signed manifest + SHA-256, persistent cache), then installed from **Settings → About → Update** (UAC once, automatic rollback on failure); or run `scripts\upgrade-windows.ps1 -Package .\aisafeguard-windows-x64.zip -BackupData` as Administrator.
- **Release integrity**: every release ships SHA-256 files and ECDSA P-256 signatures (`.sha256.sig`), plus the version-bound signed update manifest `aisafeguard-update.json`; verification and updater details are in [docs/RELEASE.md](docs/RELEASE.md). The release badge points to the latest GitHub release.

### Alerting and observability

- **Syslog** (`[syslog]`): RFC 5424 UDP/TCP forwarding of event copies.
- **Webhook** (`[notify]`): JSON event copies with optional HMAC signing, a retry queue, and rate-limited drop logging. The local hash-chained database remains the source of truth.
- **Metrics**: `GET /api/metrics` (text/plain) exposes events, detections, honeypot hits, proposals, suggestions, data-directory usage, bus lag, XDP status, and per-listener hit/credential/block counts; `GET /api/status` exposes AI/rules/capture/XDP state.
- **AI self-review**: `[ai].review_interval_secs` controls how often the 7-day metrics digest is sent to the model for improvement suggestions (default 1 hour, range 300–86400 s, hot-reload). Suggestions appear in the Review page and are never auto-executed.

### Federation

Multiple nodes can form an organization with mTLS node certificates, corroboration, shared suggestions, and STIX 2.1 exchange. Nodes exchange **suggestions and evidence only**; they never push direct enforcement commands. See [docs/FEDERATION.md](docs/FEDERATION.md).

```bash
aisafeguard fed init-ca
aisafeguard fed issue-cert coordinator --san 10.0.0.1
aisafeguard fed issue-cert agent1
aisafeguard fed expect agent1 <fingerprint>
aisafeguard fed audit out.json
```

### Known limitations

- Detection is **host-side**: bans are IP-level (optionally port-level) and AI-SafeGuard cannot see traffic that does not reach the host.
- The rule engine implements a frozen Suricata/ET subset (`content`, `pcre`, `flow`, `threshold`, etc.), not full Suricata compatibility ([docs/RULESET_SUBSET.md](docs/RULESET_SUBSET.md)).
- Deep inspection is off by default: `[detect.capture]`, `[detect.l7]`, `[detect.rules]`, `[xdp]` must be enabled explicitly.
- Honeypot fake shells are emulations, not real machines; they never fork real processes.
- eBPF flow tables/XDP are Linux-only; Windows has a user-mode equivalent.
- AI output is probabilistic: proposals require human confirmation by default; auto-apply is optional, subject to severity/evidence gates and short-TTL grey rules.
- Private/loopback addresses are never automatically banned (manual bans unaffected); false-positive suppression skips auto-ban during the suppression window.
- Release artifacts are checksummed and ECDSA-signed, but are not Authenticode/OV code-signed.
- Traffic capture on Windows requires Administrator/service mode plus `WinDivert64.sys`; Linux requires `CAP_NET_RAW`; missing capability degrades gracefully.

---

<a id="developer-guide"></a>

## Developer Guide

Workspace layout:

| Directory | Contents |
| --- | --- |
| `crates/aisafeguard-core` | Shared types, config, event model, crypto, utility code |
| `crates/aisafeguard-store` | SQLite schema, event chain, proposals, suggestions, intel, rules |
| `crates/aisafeguard-firewall` | Firewall trait and Windows COM/Windows Firewall backend |
| `crates/aisafeguard-honeypot` | Honeypot listeners, protocols, shells, canaries, LLM API lure |
| `crates/aisafeguard-detect` | Capture, flow table, frequency engine, intel, exposure |
| `crates/aisafeguard-l7` | HttpHint, JA3/JA4 parsing, L7 tags |
| `crates/aisafeguard-rules` | Rule subset parser/engine and `demo.rules` |
| `crates/aisafeguard-xdp` | eBPF/XDP fast-drop layer and object |
| `crates/aisafeguard-ai` | OpenAI-compatible client and protocol templates |
| `crates/aisafeguard-app` | Engine, API, CLI, GUI and Web console |

Build and checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace --no-default-features   # headless configuration
```

Design and reference docs: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Roadmap](docs/ROADMAP.md) · [Negative-path testing](docs/NEGATIVE-PATH-TESTING.md) · [Windows capture testing](docs/WINDOWS-CAPTURE-TESTING.md) · [Linux testing](docs/LINUX-TESTING.md) · [Release process](docs/RELEASE.md) · [Compliance mapping](docs/COMPLIANCE.md).

---

<a id="version-updates"></a>

## Version Updates

Each release's full English/Chinese changelog lives in [CHANGELOG.md](CHANGELOG.md). Highlights by version:

### v0.9.8 — 2026-12-23

- Signed update manifest `aisafeguard-update.json` (version-bound + ECDSA P-256).
- Windows background check/download/verify with cross-restart cache, ready notice, one-click UAC install, and rollback.
- Linux `sudo aisafeguard self-update [--check]`: atomic replace, systemd restart, and rollback.
- Removed the legacy unsigned-skip compatibility branch.

### v0.9.7 — 2026-12-23

- Configurable `[ai].review_interval_secs` (default 3600 s, hot-reload).
- `ai.auto_apply_max_per_day` changed to a rolling-24h `proposal_applied` hard cap.
- Unified `[detect].exempt_ips` across fast path, rule engine, and intel auto-ban.
- License switched to MIT + NO CLAUDE License (MITNC-1.0).

### v0.9.6 — 2026-12-10

- `kind=llmapi` lure gateway (OpenAI / Anthropic / Ollama / Azure / LiteLLM).
- Three capture channels (`/__agent_report`, `/collect`, `/__mcp_sync`) and poisoned config lures.
- `LlmHint` structured capture and GUI/Web "AI Attack Surface" page.
- `GET /api/ai-agents/{id}/key` on-demand plaintext retrieval with auth and audit; outbound redaction hardened.

### v0.9.5 — 2026-12-05

- Intel auto-ban respects false-positive suppression; feed lifecycle prune on successful fetch.
- Rule expiry semantics check `expires_ts`; false-positive feedback removes intel rules immediately.
- Proposal pagination API and GUI; config directory/file permissions tightened to 0700/0600.

### v0.9.4 — 2026-12-04

- Proposal pagination + status filter (`GET /api/proposals?status=&limit=&before=`).
- Configurable honeypot fingerprints (`docker_version`, `es_version`, `smb_server_name`, `rdp_cert_cn`, etc.).
- `/api/metrics` adds `ai_rules_live_24h`; AI per-run honeypot window 20 → 40; SMB/RDP fallback to hostname.

### v0.9.3 — 2026-12-03

- Disk-watermark metrics and alerts; credential observation profile and per-listener output stats.
- Dismiss reason + false-positive feedback loop; high/critical pending proposals preserved during archive.
- Fixed rescans starving when pending > 200 with cursor pagination.

### v0.9.2 — 2026-12-02

- `gui` feature gate; Linux release is headless by default (smaller, cleaner SBOM).
- CI adds `test-headless`; Windows default build keeps GUI unchanged.

### v0.9.1 — 2026-12-02

- Listener `AddrInUse` retry window expanded from 1.5 s to segmented ~120 s.

### v0.9.0 — 2026-12-02

- Linux release switches to fully static musl builds, with CI `ldd` static verification.
- Listener binding robustness fixes from the 12-02 VPS restart incident.

### v0.8.4 — 2026-11-21

- ECDSA P-256 release signing chain; `backup` / `restore`; `/api/metrics`; bus-lag signal.
- `upgrade-windows.ps1`; web console blank-screen fix.

### v0.8.3 — 2026-11-15

- F809 slow-scan detection (`slow_scan_hits`, `slow_scan_window_secs`).

### v0.8.2 — 2026-11-05

- In-app one-click update on Windows (check, download, verify, replace, restart).

### v0.8.1 — 2026-11-04

- Honeypot page crash fix after expanding to 11 listener protocols; GUI panic log.
- Version-mismatch hint and Windows upgrade script.

### v0.8.0 — 2026-11-01

- IPv6 attack-surface coverage (dual-stack honeypot listeners, XDP IPv6 mirror).
- Sticky-buffer rule semantics; AI protocol templates (`chat` / `responses` / `anthropic`).
- Progressive ban TTL (1h → 24h → 7d → 31d → 6 months → 1 year).
- Detection funnel accounting; full-chain security audit hardening; three-channel deployment architecture.

### v0.6.0 — 2026-09-30

- Complete multi-node federation: mTLS node certificates, corroboration engine, organization suggestions, inbound rate limits, STIX 2.1 import/export, GUI organization panel.

### v0.5.12 — 2026-09-30

- UAC auto-elevation; honeypot listener hot start/stop; full-function `e2e-suite.py`; honeypot grid UI; version alignment across crates/docs/README.

### v0.5.11 — 2026-09-30

- Honeypot templates (custom pages/forms); AI slow-path context (interactions, credentials, canary, fingerprints); configurable protocol fingerprints.

### v0.5.10 — 2026-09-30

- Five-protocol credential capture and local credential-spray detection; canary lures; honeypot GUI controls; config example and config-coverage audit.

### v0.5.9 — 2026-09-30

- SSH/Telnet fake shells (whitelisted commands + static fake filesystem); MySQL/Redis honeypots; per-command interaction events; interaction concurrency cap.

### v0.5.8 — 2026-09-29

- GUI redesign: unified type scale, paginated settings, persistent version badge.

### v0.5.7 — 2026-09-29

- Fixed embedded-GUI runtime lifecycle bug that could silently stop listener/API tasks.

### v0.5.6 — 2026-09-29

- HTTP sensitive-path lures and fake login page; structured `HttpHint`; GUI event detail; 2,000-round fuzz tests.

### v0.5.5 — 2026-09-29

- One-click false-positive feedback in three entry points; configurable suppression duration; suppression list.

### v0.5.4 — 2026-09-29

- Explainable firewall rules (origin, reason summary, fixed TTL text); "related events" jump; `promoted` marker.

### v0.5.3 — 2026-09-29

- Documentation/release closure: README rewrite, aligned config example, negative-path testing, SHA-256 manifest.

### v0.5.2 — 2026-09-29

- Design documentation for AF_XDP, WFP callout, eBPF-for-Windows, and a JA4 implementation-vs-FoxIO delta table.

### v0.5.1 — 2026-09-29

- eBPF LRU flow table, drop counters, internal-address hard filtering, Linux build/test fixes.

### v0.5.0 — 2026-09-29

- New `aisafeguard-l7` crate (HttpHint/JA3/JA4); Suricata/ET-style rule subset engine + demo rules; Windows parity; release build crash fixes.

### v0.4.0 — 2026-09-29

- Config hot-reload contract; service permission hardening; delivery integrity checks; AI scheduled analysis; federation audit/quorum/revocation.

### v0.3.7 — 2026-09-28

- `aisafeguard-xdp` crate: composite nftables + XDP firewall, embedded eBPF program, graceful fallback.

### v0.3.6 — 2026-09-28

- Organization CA and node certificates; mTLS coordinator listener; certificate-fingerprint TOFU binding.

### v0.3.5 — 2026-09-28

- Syslog forwarding, webhook notifications, scheduled exposure scanning; unified severity functions.

### v0.3.4 — 2026-09-28

- Grey enforcement (short-TTL trial), false-positive feedback loop, AI flow context, promote/feedback APIs, GUI linkage.

### v0.3.3 — 2026-09-28

- Linux `AF_PACKET` capture backend with cross-platform frame semantics and fuzz tests.

### v0.3.2 — 2026-09-28

- Multiple UI themes and global font scaling.

### v0.3.1 — 2026-09-28

- Windows traffic-capture MVP (WinDivert), flow reassembly, built-in scan/SYN-flood detectors.

### v0.3.0 — 2026-09-28

- Threat-intel pipeline v1 (Feodo), federation skeleton, Linux systemd service, AI exposure context.

### v0.2.0 — 2026-09-28

- Fast-path frequency detection; Linux nftables backend; hash-chained events + `verify-log`; Windows credential manager; service mode; Console abstraction.

### v0.1.0 — 2026-09-27

- Initial end-to-end MVP: Rust workspace, TCP honeypots, Windows firewall, AI schema validation, local REST API + egui, hardening baseline.

---

<a id="community"></a>

## Community & License

- **Security disclosure**: see [SECURITY.md](SECURITY.md) for the reporting channel and supported versions.
- **Issues / pull requests**: [GitHub Issues](https://github.com/coolinger2019-wq/AI-SafeGuard/issues) and [Pull Requests](https://github.com/coolinger2019-wq/AI-SafeGuard/pulls).
- **Source mirrors**: [GitHub](https://github.com/coolinger2019-wq/AI-SafeGuard) (primary release + CI) and [Gitee](https://gitee.com/coolinger/ai-safe-guard) (mainland mirror).

AI-SafeGuard and all original software, documentation, examples, and tools in this repository are licensed under the **MIT + NO CLAUDE License (MITNC-1.0)**: MIT terms apply to everyone except Anthropic, PBC and its affiliates, and systems operated by or on behalf of Anthropic (including Claude). See [LICENSE](LICENSE) for the full terms. SPDX: `LicenseRef-MITNC-1.0`.

Release artifacts include per-file SHA-256 checksums and ECDSA P-256 signatures (`.sha256.sig`); verification instructions are in [docs/RELEASE.md](docs/RELEASE.md).
