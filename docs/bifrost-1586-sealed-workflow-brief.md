# Sealed Image Deployment Workflow — PQC Proxy PoC Learnings

UX + Engineering review of sealed image deployment workflow pain points

**Author:** Amy Ralph, Principal PM — RHEL Security / IdM
**Date:** 2026-12-11
**Status:** Working PoC with 4 sealed image types, Ansible automation, CI pipeline

---

## Context

The PQC Proxy PoC (`pqc-proxy-poc`) builds and deploys sealed bootc images for 4 proxy/bastion patterns (nginx, HAProxy, stunnel, SSH). The sealing workflow — container image build → UKI generation → composefs + fs-verity → Secure Boot signing — exercises the same toolchain that large enterprise customers described friction with. This brief maps what we built and learned to each pain point identified in the sealed image deployment workflow review.

The PoC is on RHEL 10.3 bootc with OpenSSL 3.5+ and uses `podman build` with multi-stage Containerfiles, not `bootc-image-builder` for the sealed stages.

---

## Pain Point Mapping

### 1. Combined feature set does not work end to end

**What we built:** A 3-stage Containerfile pipeline that chains the pieces in the correct order:

| Stage | Containerfile | What it does |
|-------|--------------|--------------|
| 1. Base | `Containerfile.base` | RHEL 10.3 bootc + service package + crypto policy + configs |
| 2. Sealed | `Containerfile.sealed` | `split-kernel-and-rootfs` → `ukify` → composefs with fs-verity |
| 3. Production | `Containerfile.production` | Customer layers own CA, re-seals with own SB keys |

**What we learned:** The pieces do chain, but only if you get the order exactly right. The critical constraint is that `ext4` must be the root filesystem type (not `xfs`) for fs-verity content verification to work. We bake this via a `bootc` config drop-in (`00-ext4-default.toml`) in Stage 1. Without it, the sealed stage silently produces an image that boots but has no integrity verification.

**Recommendation:** The `ext4` requirement for fs-verity should be a hard error in the sealing toolchain, not a silent degradation. A pre-flight check in `bootc` or the sealing tools that says "fs-verity requires ext4 root; current config specifies xfs" would have saved us investigation time.

### 2. Documentation does not match actual behavior

**What we built:** `validate-sealed.sh` — 18 executable assertions that verify the sealed image pipeline is correctly configured. This functions as runnable documentation: if the assertion passes, the path/config/behavior is correct.

**Examples of things we caught:**
- SSH host keys must go to `/var/lib/ssh-host-keys/` to match `sshd_config`, not the cert provisioning script's default of `/var/lib/certs/ssh-host-keys/`. The docs implied one path; the config required another.
- HAProxy requires cert-before-key ordering in combined PEM files. Standard OpenSSL output is key-first. No doc mentioned this.
- `bootc container lint --fatal-warnings` catches systemd unit issues during build, but only if you run it — it's not automatic in `podman build`.

**Recommendation:** Ship a `bootc seal --preflight` command that runs the equivalent of our validation script before attempting the actual seal. Catching mismatches before the 10-minute build cycle is worth more than catching them after.

### 3. Sealing twice (or more)

**What we built:** Explicit Tier 1 / Tier 2 model:

- **Tier 1 (universal sealed):** We seal once at the end of Stage 2. The base image (Stage 1) is never sealed — it's a standard bootc image.
- **Tier 2 (customer sealed):** `Containerfile.production` takes the *base* image (not the sealed image), layers the customer CA, then seals once. It does NOT build FROM the Tier 1 sealed image.

**What we learned:** The natural instinct is to `FROM` the sealed Tier 1 image and add your CA. This double-seals and breaks composefs verification because the first seal's digest no longer matches after the second `COPY`. We had to design the Containerfile.production to explicitly start from the unsealed base.

**Recommendation:** This is the single most important thing to make obvious in the workflow. The pattern should be:

```
[base image] ──build──> [unsealed with your layers] ──seal (once)──> [done]
```

Not:
```
[sealed base] ──add layers──> [re-seal] ──broken──> [debug for hours]
```

A `bootc seal` command that refuses to operate on an already-sealed image (or at minimum warns loudly) would prevent this.

### 4. UKI signing and key handling complexity

**What we built:**

- `generate-keys.sh` — creates test Secure Boot keys (PK, KEK, db) in one command
- `--mount=type=secret` in the sealed Containerfile — signing keys are never `COPY`'d or passed via `ARG`. They exist only during the `RUN` step that calls `ukify`, never in any image layer.
- CI workflow handles signing in GitHub Actions with `cosign` — keys stay in CI secrets, never distributed.

**What we learned:** The `--mount=type=secret` pattern works cleanly but is poorly documented for the UKI signing use case. Most examples show it for registry credentials, not for Secure Boot key material. We spent time figuring out the correct mount path inside the `ukify` invocation.

**Recommendation:** Provide a reference Containerfile snippet for UKI signing with `--mount=type=secret`. The pattern is 5 lines but those 5 lines took disproportionate effort to get right. Also: a `--secret` flag on `bootc seal` (if that command is created) would eliminate the need to understand podman build secrets at all.

### 5. No single guided end-to-end path

**What we built:** Ansible roles and playbooks that automate the full deployment:

```
ansible-playbook deploy-idm.yml -i inventory/lab.yml
```

This single command:
1. Runs `bootc switch` to the sealed image
2. Reboots into the sealed OS
3. Enrolls in FreeIPA (IPA client install)
4. Triggers first-boot cert provisioning (certmonger or self-signed)
5. Verifies certs landed, service is running, composefs is active

We also built a `first-boot-certs.service` (systemd oneshot) that runs `provision-certs.sh` on first boot with an idempotency guard (`ConditionPathExists=!/var/lib/certs/.provisioned`). The operator deploys the image; certs appear automatically.

**What we learned:** The gap isn't tooling — `bootc switch` and `podman build` work. The gap is the connection tissue between building, deploying, and having a working system. Our Ansible playbook is that tissue. Without it, the operator needs to manually sequence: image pull → bootc switch → reboot → wait → enroll → provision certs → verify. That's 7 steps across 2 reboots with timing dependencies.

**Recommendation:** A `bootc deploy` command (or guided `bootc switch` variant) that handles post-switch enrollment and cert provisioning via a declarative config would collapse the 7-step sequence into 1. The config could ship inside the image at a well-known path (e.g., `/etc/bootc/deploy.d/`).

### 6. Centralized vs. distributed signing

**What we built:** Signing happens exclusively in CI (GitHub Actions):

- Build secrets (`secureboot_key`, `secureboot_cert`) live in GitHub Actions secrets
- `cosign sign` runs in CI after push to GHCR
- No signing keys exist on target machines or build VMs
- Ansible deployment pulls pre-signed images — no signing on the fleet

**What we learned:** This matches the enterprise requirement exactly. The CI pipeline is the signing authority. Edge/fleet machines are consumers, not signers. The `--mount=type=secret` pattern in the Containerfile means even the CI runner doesn't persist the keys beyond the build step.

**Recommendation:** Make "CI signs, fleet consumes" the default documented pattern. Show the GitHub Actions / GitLab CI snippet prominently. The alternative (operator signs locally) should be explicitly labeled as "development/testing only."

### 7. Enforcement expectation

**What we built:** composefs + fs-verity in the sealed stage provides content verification — any on-disk tampering causes an I/O error on read. The UKI embeds the composefs digest, and Secure Boot verifies the UKI. This gives a trust chain from firmware to every file on the root filesystem.

**What's missing:** IPE (Integrity Policy Enforcement) is the kernel-level execution policy that says "only run code from fs-verity-verified files." Our images are fs-verity-ready but we haven't integrated IPE policy configuration into the sealed image or the deployment workflow.

**Recommendation:** The sealed image Containerfile should have an optional IPE policy drop-in. When IPE ships, adding enforcement to an existing sealed image should be a one-line Containerfile change (`COPY ipe-policy.conf /etc/ipe/`), not a workflow redesign.

---

## Artifacts Available

| Artifact | Location | Status |
|----------|----------|--------|
| 3-stage Containerfile pipeline | `sealed/Containerfile.{base,sealed,production}` | Working, 11 commits |
| Cert provisioning (3 modes) | `sealed/scripts/provision-certs.sh` | Working, 9 test assertions |
| First-boot systemd service | `sealed/config/first-boot-certs.service` | Working |
| Ansible roles + playbooks | `sealed/ansible/` | Syntax-checked, not yet run on live hosts |
| Validation script (18 assertions) | `sealed/validate-sealed.sh` | Passing |
| CI build + sign pipeline | `.github/workflows/sensitivity-scan.yml` | PR build-check + main push/sign |
| Architecture HTML page | `docs/architecture.html` | Published to product-talks |
| Beaker test reservation | J:1200619497 | RHEL 10.3 x86_64, provisioning now |

**Repo:** `github.com/Amy-Ra-lph/pqc-proxy-poc` branch `worktree-sealed-pqc-images`

---

## Recommended actions

1. **Share the 3-stage Containerfile pattern** with the UX/Engineering review as a worked example of pain points 1, 3, and 4 solved together
2. **Propose `bootc seal --preflight`** to address pain point 2 (executable validation before the build cycle)
3. **Propose refusing to seal an already-sealed image** to prevent the double-seal trap (pain point 3)
4. **Reference the Ansible automation** as the kind of "guided end-to-end path" enterprise customers are asking for (pain point 5)
5. **Position IPE policy as a Containerfile drop-in**, not a separate workflow, to meet pain point 7
