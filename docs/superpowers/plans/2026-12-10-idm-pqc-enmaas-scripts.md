# IdM PQC EnMaaS Scripts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Author the 10 TODO scripts (+ client setup + topology) that `ENMAAS-HANDOFF.md` requires before the idm-ci multi-node PQC test run.

**Architecture:** Centralized tunnel proxy (per handoff correction, lines 231–236): legacy clients connect classically to `pqc-proxy`, which terminates PQC TLS toward `idm-server`. LDAPS is double-stunnel chained on the proxy (classical TLS listener → plain localhost → PQC client → IdM stunnel). KDC supports two modes because `kinit` speaks raw Kerberos, not TLS: **Mode A** (centralized): plain TCP forward of :88 on the proxy VLAN; **Mode B** (strict, Test 2 as written): client-side stunnel in client mode (plain-accept 127.0.0.1:1088 → classical TLS → proxy acceptor → PQC → IdM). Pattern 2 (S4U2Proxy) runs on the same proxy host.

**Tech Stack:** bash (`set -euo pipefail`), stunnel ≥5.80 / OpenSSL ≥3.5 (RHEL 10.2 side), socat, FreeIPA `ipa` CLI, Apache httpd + mod_ssl + mod_auth_gssapi, sssd, krb5-workstation, openldap-clients.

**Spec:** `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/ENMAAS-HANDOFF.md` (requirements + topology sketch) and `/home/afarley/DevSpace/pqc-proxy-poc/docs/IDM-PQC-PATTERNS.md` §2 (Pattern 1 configs), §3 (Pattern 2 configs). The plan argues from both; executors read both.

## Global Constraints

- PQC group: `X25519MLKEM768` with fallback `X25519:prime256v1` — exact string `curves = X25519MLKEM768:X25519:prime256v1` on every PQC stunnel/httpd listener.
- Fixed ports: IdM stunnel server accepts `7636` (→127.0.0.1:636) and `7088` (→127.0.0.1:88). Proxy classical LDAP listener `:636`, proxy KDC plain-forward `:88` (Mode A), proxy KDC TLS acceptor `:7088` (Mode B), proxy plain internode `127.0.0.1:16366` / `127.0.0.1:17088`. Client-side stunnel (Mode B) accepts `127.0.0.1:1088`.
- Hostnames/realm (lab-fixed): `idm.example.test`, `pqc-proxy.example.test`, `app.example.test`, realm `EXAMPLE.TEST`, domain `example.test`.
- Client krb5 must force TCP for tunneled KDC: `udp_preference_limit = 1`.
- All scripts `#!/bin/bash`, `set -euo pipefail`, idempotent (safe re-run — idm-ci reprovisions and Phase-2 reruns scripts).
- Test scripts print `✓/✗ NAME` results with pass/fail counters and exit with the fail count, matching `stunnel-pqc/test.sh` conventions.
- No silent success: every test checks explicit output markers before printing ✓ (poc verification rules).
- Scripts run on target VMs via idm-ci provisioning; they must not assume a git checkout on the VM — each script is self-contained or sources `scripts/common.sh` shipped alongside it.
- Classification header comment `# RH Only` in every file.

## Review Focus

(Spec-implied failure modes no single task's happy path exercises; each gets a pinned test in the owning task.)

1. **RHEL 6/7 TLS compatibility** — proxy classical listener must accept TLS 1.2 with legacy ciphers (OpenSSL 1.0.1-era clients); RHEL 6 `ldapsearch` fails on TLS 1.3-only listeners. → Task 4 pin: `sslVersion = TLSv1.2` (floor, not ceiling) + broad `ciphers` on the proxy's classical section only; Task 9 test asserts RHEL 7 `ldapsearch` success against the proxy.
2. **Missing readiness checks** — a dead upstream (socat/stunnel not yet up) makes tests hang or "pass" silently. → Tasks 9–11 pin: a `wait_port()` helper must confirm both tunnel endpoints listening before any protocol test; timeout ⇒ explicit `✗`.
3. **S4U2Proxy runtime prerequisites** — RHEL 10.2 SELinux denies httpd ccache writes and `GssapiDelegCcacheDir` must exist with `httpd_var_run_t` context; 500s otherwise despite correct Apache config. → Task 7 pin: script creates `/run/httpd/ccaches` + `semanage`/`chcon` mapping; Task 11 test asserts HTTP 200 *and* principal != `HTTP/proxy...`.
4. **UDP fallback** — KDC defaults to UDP, bypassing the TCP tunnel entirely: tests would "pass" without exercising the tunnel. → Task 5 pin: client krb5.conf writes `udp_preference_limit = 1`; Task 10 asserts `klist` success *and* tcpdump shows zero UDP:88 from client.
5. **DNS/hostname resolution** — lab VMs get idm-ci-assigned names, not `*.example.test`; SPNEGO and TLS verification break on mismatch. → Task 2 pin: `ipa-server-install --domain example.test` with `/etc/hosts` entries pushed by every setup script; Task 11 asserts curl uses `https://pqc-proxy.example.test` and the returned principal matches the kinit user.

---

### Task 1: Shared environment helper — `scripts/common.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/common.sh`

**Interfaces:**
- Produces (sourced by every later script):
  - Vars: `REALM=EXAMPLE.TEST`, `DOMAIN=example.test`, `IDM_HOST=idm.example.test`, `PROXY_HOST=pqc-proxy.example.test`, `APP_HOST=app.example.test`, `LDAPS_PQC_PORT=7636`, `KDC_PQC_PORT=7088`, `LDAP_LOCAL_PORT=16366`, `KDC_LOCAL_PORT=17088`, `PQC_CURVES="X25519MLKEM768:X25519:prime256v1"`
  - Functions: `log()`, `die()`, `require_root()`, `require_host <fqdn>` ( Guards against running a role script on the wrong VM), `wait_port <host> <port> [timeout=30]` (polls `timeout 1 bash -c "</dev/tcp/$1/$2"`; returns 1 on timeout), `result() <name> <true|false>` + `PASS`/`FAIL` counters, `ensure_etchosts()` (idempotent appends of idm/proxy/app entries).

- [ ] **Step 1:** Write `common.sh` with the exact vars/function signatures above. No other content.
- [ ] **Step 2:** Verify locally: `bash -n scripts/common.sh && shellcheck -x scripts/common.sh` — expect no errors. (Workstation Bash is blocked in the authoring session; executor must run this.)
- [ ] **Step 3:** Commit: `git -C ~/DevSpace/pqc-proxy-poc add idm-pqc/scripts/common.sh && git commit -m "feat(idm-pqc): shared env helper for EnMaaS scripts"`

### Task 2: IdM server install — `scripts/setup-idm.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-idm.sh`

**Interfaces:**
- Consumes: `common.sh` (all vars, `require_host "$IDM_HOST"`, `ensure_etchosts`).
- Produces: running IdM server, realm `EXAMPLE.TEST`, admin password in `/root/.ipa_admin_pw` (chmod 600); test users `alice` (pw `Secret123`) and `bob` in group `pqc-test-users`; IdM-issued server cert for stunnel at `/etc/stunnel/certs/idm.pem` + key (via `ipa-getcert` for `idm.example.test` with SAN `localhost`) — Task 3 mounts this. Writes marker `/var/lib/.idm-setup-done` for idempotency.

- [ ] **Step 1:** Write script. Skeleton: idempotency guard (marker file + `ipa` CLI probe so re-run on live server is a no-op), `ipa-server-install --domain $DOMAIN --realm $REALM --admin-password … --ds-password … --mkhomedir --unattended`, then user/group creation, then `ipa-getcert request -f /etc/stunnel/certs/idm.pem -k /etc/stunnel/private/idm.key -K ldap/$IDM_HOST -D localhost` and `ipa-getcert list -w` wait.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 3: Server-side stunnel (IdM host) — `scripts/setup-stunnel-server.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-stunnel-server.sh`
- Create: `config/stunnel-server.conf` (drop-in template rendered by the script)

**Interfaces:**
- Consumes: Task 2 cert/key paths, `common.sh` vars.
- Produces: systemd service `stunnel-idm` listening `[ldaps-pqc] accept = 7636 → connect = 127.0.0.1:636` and `[kdc-pqc] accept = 7088 → connect = 127.0.0.1:88`, both `sslVersion = TLSv1.3`, `curves = $PQC_CURVES`, `cert`/`key` from Task 2, `sessionCacheSize = 0` (matches `stunnel-pqc/stunnel.conf` idioms). Enabled + started.

- [ ] **Step 1:** Write conf template (values exactly as Produces) + script (render conf to `/etc/stunnel/idm.conf`, create systemd unit `Type=simple` `ExecStart=/usr/bin/stunnel /etc/stunnel/idm.conf`, enable, `wait_port` self-check, firewall `--add-port=7636,7088/tcp`).
- [ ] **Step 2:** Verify a rendered config locally: run the render step against a temp dir and `stunnel` not required — `bash -n` both files, then `sshd`-free check: confirm rendered conf contains the exact `curves` string via `grep`.
- [ ] **Step 3:** Commit.

### Task 4: Centralized tunnel proxy — `scripts/setup-stunnel-proxy.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-stunnel-proxy.sh`
- Create: `config/stunnel-proxy.conf` (template)

**Interfaces:**
- Consumes: `common.sh` vars; Task 3's listening ports on `$IDM_HOST`.
- Produces on `pqc-proxy.example.test`:
  - `[ldaps-classical]` — server mode, `accept = 636`, `connect = 127.0.0.1:16366`, **`sslVersion = TLSv1.2`** (floor for RHEL 6/7), broad legacy `ciphers` list, self-signed classical cert for `$PROXY_HOST` (script generates if absent).
  - `[kdc-classical]` — server mode, `accept = 7088`, `connect = 127.0.0.1:17088`, same classical TLS settings (used only by Mode B client-side stunnel).
  - `[ldaps-pqc-out]` — `client = yes`, `accept = 127.0.0.1:16366`, `connect = $IDM_HOST:7636`, `sslVersion = TLSv1.3`, `curves = $PQC_CURVES`.
  - `[kdc-pqc-out]` — `client = yes`, `accept = 127.0.0.1:17088`, `connect = $IDM_HOST:7088`, PQC values.
  - Mode A KDC plain forward: socat systemd unit `kdc-forward` — `socat TCP-LISTEN:88,fork,reuseaddr TCP:127.0.0.1:17088`.
  - Firewall opens `636,7088,88/tcp`. Self-check: `wait_port` on all four local listeners.

- [ ] **Step 1:** Write conf template (sections exactly as Produces) + script (install stunnel/socat, render, generate classical cert with SAN `$PROXY_HOST`, two systemd units: `stunnel-proxy` one config, `kdc-forward` socat, enable both, firewall, self-check, print explicit "PROXY READY" marker).
- [ ] **Step 2:** `bash -n` + `shellcheck` both files; grep rendered conf for the four section headers and exact `curves` string.
- [ ] **Step 3:** Commit.

### Task 5: Legacy client setup — `scripts/setup-client.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-client.sh`

**Interfaces:**
- Consumes: `common.sh` vars; proxy listeners from Task 4.
- Produces on each legacy client (arg `$1` = `centralized|strict`):
  - Both modes: `/etc/krb5.conf` with `EXAMPLE.TEST` realm; `udp_preference_limit = 1`; Mode centralized → `kdc = pqc-proxy.example.test` (TCP :88 via socat), Mode strict → `kdc = 127.0.0.1:1088`.
  - Both modes: `/etc/openldap/ldap.conf` with `TLS_CACERT` pointing at exported IdM CA (script fetches from `http://$IDM_HOST/ipa/config/ca.crt` — classical hop).
  - Mode centralized: `URI ldaps://pqc-proxy.example.test` (client speaks classical TLS directly to the proxy's Task 4 listener — no client-side stunnel for LDAP). `sssd.conf` `--with-sssd` variant: `ldap_uri = ldaps://pqc-proxy.example.test`.
  - Mode strict (KDC and LDAP both wrapped locally; stunnel client-mode accept side is **plain TCP**): client-side stunnel sections `accept = 127.0.0.1:1088 → connect = $PROXY_HOST:7088` (KDC) and `accept = 127.0.0.1:1636 → connect = $PROXY_HOST:636` (LDAP), `client = yes`, classical `sslVersion = TLSv1.2` (RHEL 7 OpenSSL 1.x has no MLKEM — PQC happens proxy→IdM). Client `ldap.conf` then uses `URI ldap://127.0.0.1:1636` (**plain** LDAP into local stunnel — note scheme), `krb5.conf` `kdc = 127.0.0.1:1088`. systemd unit `stunnel-client-strict`.
  - `ensure_etchosts` for all three FQDNs (lab DNS doesn't serve example.test).

- [ ] **Step 1:** Write script with mode arg, rendering the exact files above.
- [ ] **Step 2:** `bash -n` + `shellcheck`; grep rendered `/tmp` output for `udp_preference_limit = 1` in both modes.
- [ ] **Step 3:** Commit.

### Task 6: Delegation rules — `scripts/setup-delegation-rules.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-delegation-rules.sh`

**Interfaces:**
- Consumes: Task 2 IdM + admin cred; `common.sh` vars.
- Produces: the six `ipa` commands from spec §3 (service-add ×2, delegation rule/target add, add-member ×2, add-target, getkeytab to `/tmp/http-proxy.keytab` transferred to proxy by Task 7's scp step — script leaves it at `/root/http-proxy.keytab` mode 600), `ipa service-mod HTTP/$PROXY_HOST --ok-to-auth-as-delegate=true`. Idempotent: `ipa service-show`/`ipa servicedelegationrule-show` probes before each add.

- [ ] **Step 1:** Write script. Use spec §3 commands verbatim substituting `$REALM`/host vars; `kinit admin` from `/root/.ipa_admin_pw` first; skip-and-log each already-present object.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 7: PQC delegation proxy (httpd) — `scripts/setup-httpd-proxy.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-httpd-proxy.sh`
- Create: `config/httpd-proxy.conf` (template)

**Interfaces:**
- Consumes: Task 4 proxy host, Task 6 keytab (scp'd from idm host by this script), `common.sh` vars.
- Produces on proxy: `/etc/httpd/conf.d/pqc-proxy.conf` = spec §3 config exactly, with `ServerName pqc-proxy.example.test`, `ProxyPass / http://app.example.test:80/`, PQC curves line, `GssapiCredStore keytab:/etc/httpd/keytab/proxy.keytab` (mode 640 root:apache), `/run/httpd/ccaches` created with `httpd_var_run_t` SELinux mapping (Review Focus 3), https cert for `$PROXY_HOST` from IdM CA (`ipa-getcert`), SELinux boolean `httpd_can_network_connect=1` for the proxy_pass, firewalld `443/tcp`.

- [ ] **Step 1:** Write conf template + script (scp keytab from idm, semanage/chcon ccache dir, `httpd -t` config check before restart, explicit READY marker).
- [ ] **Step 2:** `bash -n` + `shellcheck`; `httpd -t` runs only on the VM — locally grep template for `GssapiUseS4U2Proxy on` and exact curves line.
- [ ] **Step 3:** Commit.

### Task 8: Backend app — `scripts/setup-backend-app.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/setup-backend-app.sh`

**Interfaces:**
- Consumes: `common.sh`; keytab `HTTP/app.example.test` fetched from idm host.
- Produces on backend (RHEL 8, classical): httpd vhost :80, `DocumentRoot` with `/api/whoami` CGI returning `GSS_NAME` env var as body (so the delegation test can assert identity), mod_auth_gssapi with `GssapiCredStore keytab:/etc/httpd/keytab/app.keytab`, `Require valid-user`, `httpd_can_network_connect`, firewalld 80/tcp.

- [ ] **Step 1:** Write script; whoami must print `REMOTE_USER`-equivalent (mod_auth_gssapi sets `GSS_NAME`) — exact assertion string contract for Task 11: body line `PRINCIPAL=<user>@EXAMPLE.TEST`.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 9: LDAP tunnel test — `scripts/test-ldap-tunnel.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/test-ldap-tunnel.sh`

**Interfaces:**
- Consumes: `common.sh` (`wait_port`, `result`), Task 4 proxy, Task 2 test user `alice`; port 636.
- Produces: 3 checks, each gated on explicit output markers:
  1. `wait_port` proxy:636 then `ldapsearch -H ldaps://pqc-proxy.example.test -x -D "uid=alice,cn=users,cn=accounts,dc=example,dc=test" -w Secret123 -b "dc=example,dc=test" "(uid=alice)"` — ✓ only if output contains `dn: uid=alice`.
  2. From the proxy host (idm-ci runs remotely via ssh): `openssl s_client -connect idm:7636 -groups X25519MLKEM768` — ✓ only if `X25519MLKEM768` appears in negotiated-group output (mirror `stunnel-pqc/test.sh` Test 1 parsing).
  3. `sss` lookup if sssd configured: `getent passwd alice@example.test` — ✓ only if non-empty and exit 0.

- [ ] **Step 1:** Write script using the `result()` counter style of `stunnel-pqc/test.sh`; every command wrapped so a hang cannot pass (`timeout 30`).
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 10: KDC tunnel test — `scripts/test-kinit-tunnel.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/test-kinit-tunnel.sh`

**Interfaces:**
- Consumes: `common.sh`, Task 5 client krb5 config, Task 3/4 tunnel; `alice`.
- Produces: 3 checks:
  1. `echo Secret123 | kinit alice@EXAMPLE.TEST` — ✓ only if exit 0; then `klist` output contains `krbtgt/EXAMPLE.TEST@EXAMPLE.TEST`.
  2. Packet check on PQC segment (runs via ssh on either tunnel host; needs root; skip with explicit `SKIP — no tcpdump` if absent, never silent): `tcpdump -i any -c 20 'host idm.example.test and port 7088'` during a fresh kinit — ✓ only if ≥1 packet seen AND zero `udp port 88` packets from the client in a parallel capture (Review Focus 4).
  3. Negative check Mode A: confirm `krb5.conf` has `udp_preference_limit = 1` — ✓ only on grep hit.

- [ ] **Step 1:** Write script; all kinit invocations via `timeout 30`.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 11: Delegation test — `scripts/test-delegation.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/test-delegation.sh`

**Interfaces:**
- Consumes: `common.sh`, Tasks 6–8; alice with valid TGT (script runs `kinit` first, exits ✗ if kinit fails).
- Produces: 3 checks:
  1. `curl --negotiate -u : --cacert <idm-ca> https://pqc-proxy.example.test/api/whoami` — ✓ only if HTTP 200 **and** body contains `PRINCIPAL=alice@EXAMPLE.TEST` **and** body does NOT contain `HTTP/proxy` (Review Focus 3 identity assertion).
  2. PQC frontend check from client: `openssl s_client -connect pqc-proxy.example.test:443 -groups X25519MLKEM768` — ✓ only if MLKEM group negotiated.
  3. KDC evidence: ssh to idm host, `journalctl -u krb5kdc | grep -i s4u2proxy` (or kadmind log tail) around test timestamp — ✓ only if a matching line exists; else explicit `✗ no S4U2Proxy evidence`.

- [ ] **Step 1:** Write script; curl via `timeout 30`, `curl -w '%{http_code}'` check.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 12: Perf baseline — `scripts/test-perf.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/test-perf.sh`

**Interfaces:**
- Consumes: `common.sh`; alice; both direct (`ldaps://idm.example.test` — reachable only from RHEL 10.2/PQC-capable hosts, so script takes `$1 = host-mode: legacy|pqc-native`) and tunneled paths.
- Produces (spec Test 6): loops of 200 (spec says 1000 — make loop count env-overridable `PERF_N`, default 200 for CI time) sequential `ldapsearch` via `time`, median via `sort -n | awk` (no external deps), prints `MEDIAN_TUNNEL=<ms> MEDIAN_DIRECT=<ms> OVERHEAD=<ms>`; PASS if `OVERHEAD < 1` ms per spec's `<1ms` expectation, WARN-not-FAIL for 1–5ms, FAIL above. Also 50 kinit timings same machinery (kdestroy between iterations).

- [ ] **Step 1:** Write script.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 13: Master runner — `scripts/validate-idm-pqc.sh`

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/scripts/validate-idm-pqc.sh`

**Interfaces:**
- Consumes: Tasks 9–12 test scripts; `common.sh`.
- Produces: orchestrator in the style of `validate-all.sh`: takes target host-map (which VM plays which role) from env `CLIENT7`, `CLIENT8`, `CLIENT10`, `PROXY`, `IDM`, `APP` (ssh via `~/.ssh/idm_ci_key` per poc rules); ssh-distributes each setup script to its role host, runs it, requires the script's explicit READY marker (never silence); then runs each test script on its client; aggregates pass/fail counts per test; writes `/home/afarley/EnMaaS/poc/RESULTS.md` section per CLAUDE.md output format; exit = total fails.

- [ ] **Step 1:** Write script: dispatch map ssh host roles → scripts; `set -euo pipefail` off for the aggregation phase so one failed test doesn't abort the matrix.
- [ ] **Step 2:** `bash -n` + `shellcheck`.
- [ ] **Step 3:** Commit.

### Task 14: Topology file + handoff status update

**Files:**
- Create: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/idm-ci-topology.yaml`
- Modify: `/home/afarley/DevSpace/pqc-proxy-poc/idm-pqc/ENMAAS-HANDOFF.md:255-265` (status table: TODO → DONE, script paths)
- Create: `/home/afarley/EnMaaS/poc/RESULTS.md` entry (script set built, static checks pending/done, E2E pending idm-ci VMs)

**Interfaces:**
- Consumes: all scripts; handoff topology sketch (lines 149–211).
- Produces: topology YAML matching the handoff sketch but updated for the centralized-proxy correction: `legacy-client-7/8` packages drop `stunnel` (strict mode adds it back via `setup-client.sh strict`), each host's `scripts:` list names the exact Task 1–13 files, RHEL 6 host included with `min-install` note (idm-ci RHEL 6 provisioning is unproven — flagged in RESULTS.md, not silently dropped).

- [ ] **Step 1:** Write YAML; every `scripts:` entry must exist on disk per the handoff table.
- [ ] **Step 2:** Validate: every path in YAML `scripts:` exists (grep YAML against `ls`) — locally without Bash this is a Read cross-check; executor runs it.
- [ ] **Step 3:** Update handoff status table + RESULTS.md findings.
- [ ] **Step 4:** Commit.

---

## Execution Notes (deviations from standard TDD)

- No local test harness can execute these scripts (multi-VM, RHEL 6/7/8/10.2) — local verification is `bash -n` + `shellcheck` + template greps; real verification is Task 13 on idm-ci VMs. TDD-style red/green is preserved at the E2E phase only.
- **Workstation Bash was fully blocked (sandbox auto-deny) in the planning session** — every "run/commit" step is pending until an executor session has working Bash. Static checks and commits are part of execution, not this plan.
- E2E run requires idm-ci VM parameter set (Jenkins `trigger-test-suite-tool`) — separate follow-up after scripts land; Beaker reservation also expired (preflight), flagged DECISION NEEDED in RESULTS.md, not acted on.

## Decision Needed (user)

KDC tunnel mode for the idm-ci run (both are built; the topology YAML must pick a default):
- **Mode A (centralized, recommended)** — proxy plain-forwards :88 on the client VLAN; matches the handoff's centralized-proxy recommendation; Kerberos stays symmetric-crypto-protected (design doc §1: pre-auth/session keys already quantum-safe); no client-side stunnel.
- **Mode B (strict)** — client-side stunnel per legacy client; TLS-only on the wire per Test 2's validation wording; contradicts "no client-side stunnel needed" correction and adds per-client failure surface.
