# SSG datastream versions pinned for audit-story analysis

The per-distro rule-ID lists under this directory were extracted from these
specific downstream `scap-security-guide` package versions.
**These were the versions the AlmaLinux AppStream repos shipped as of
2026-12-24** — i.e., what `oscap` saw at install time on that date.

> **These lists are a snapshot**, so treat the date above as the age of
> everything in this directory. Drift from them used to go unnoticed
> entirely — that was #90: AlmaLinux 8 moved from SSG 0.1.74 to 0.1.81, its
> `stig` profile switched to the `FIPS:STIG` sub-policy and dropped most of
> the FIPS-only rules it used to select, and ks-gen kept applying plain
> `FIPS` — so `configure_crypto_policy` failed on every AL8 STIG host until a
> real install turned it up. `.github/workflows/ssg-drift.yml` now re-extracts
> from the live repos weekly and opens an `ssg-drift` issue when these files
> stop matching shipping content; re-extract per the recipe below when it
> does.

| Distro | distro key | Package | Version | Source URL |
|---|---|---|---|---|
| AlmaLinux 8.10 | `alma8` | `scap-security-guide` | `0.1.83-1.el8_10.alma.1` | https://repo.almalinux.org/almalinux/8/AppStream/x86_64/os/Packages/scap-security-guide-0.1.83-1.el8_10.alma.1.noarch.rpm |
| AlmaLinux 9 (latest) | `alma9` | `scap-security-guide` | `0.1.82-2.el9_8.alma.5` | https://repo.almalinux.org/almalinux/9/AppStream/x86_64/os/Packages/scap-security-guide-0.1.82-2.el9_8.alma.5.noarch.rpm |
| AlmaLinux 10 (latest) | `alma10` | `scap-security-guide` | `0.1.82-2.el10_2.alma.4` | https://repo.almalinux.org/almalinux/10/AppStream/x86_64/os/Packages/scap-security-guide-0.1.82-2.el10_2.alma.4.noarch.rpm |

> **AlmaLinux install media is far behind these.** The versions above are what
> the *repos* ship. The AlmaLinux 8.10 DVD carries `scap-security-guide`
> **0.1.72**, nine releases back, and `install.source` defaults to `MEDIA`. So
> oscap remediates against media content unless the `%post` upgrade reaches the
> network — which is why the kickstart upgrades the package before remediating,
> and why the FIPS disable set is a union rather than one pin (#90).

## Media floors

`floors/<distro>-<version>-stig-selected.txt` records what the *oldest supported
install media* selects, alongside the current pins above. Guards read the union
of the two: a rule the running content does not select is inert, but one it does
select and that cannot pass off FIPS is a live regression (#67, #81).

| Distro | Floor | Where it came from |
|---|---|---|
| `alma8` | `0.1.72-2.el8_9.alma.1` | the AlmaLinux 8.10 DVD's AppStream payload |
| `alma8` | `0.1.82-1.el8_10.alma.1` | the AppStream repo until 0.1.83 replaced it (see below) |
| `alma9` | `0.1.76-1.el9_5.alma.1` | vault.almalinux.org 9.5 GA snapshot |
| `alma10` | `0.1.78-1.el10_0.alma.1` | vault.almalinux.org 10.0 GA snapshot |

The AL8 `0.1.82` entry is not install media: it is content the repos shipped
between the 8.10 DVD's 0.1.72 and today's 0.1.83. A host or mirror not yet
updated still runs it, and it alone selects `fips_crypto_subpolicy`, which a
MODERN/FUTURE host cannot pass. Without it the guards would ask for that disable
to be dropped (#150). Do the same for any retired release that selects a rule
ks-gen disables and neither the media nor the current pin does.

Add a floor when a new install medium is supported: extract its datastream, run
the extractor against it, and keep only the `*-stig-selected.txt` and
`*-stig-refine-values.txt` outputs under `floors/`.

`ks-gen verify` reads these same pins from `src/ks_gen/verify/ssg_version.py`
and tells the operator when the host it is checking runs different content.
The two copies are kept honest by `tests/test_verify_ssg_version.py`, which
fails if this table and that module disagree — so update **both** on a bump.

## Re-extraction recipe (reproducibility for SSG version bumps)

Tools needed: `curl`, `rpm2cpio`, `cpio`, `gzip`. On a Debian-family WSL:
`sudo apt install rpm2cpio cpio` (the rest are preinstalled).

`scripts/audit_story/fetch_shipping_datastreams.sh` downloads whatever each
distro ships *right now* — it resolves the highest `scap-security-guide` RPM in
each AlmaLinux AppStream repo, so it does not need updating when a version
moves. `ssg-drift.yml`
runs this same script; keeping one copy is the point.

```bash
WORK=/tmp/ssg-extract

# Downloads the 3 datastreams and prints "<label> package: <exact filename>"
# for each (also written to $WORK/shipping-versions.txt).
scripts/audit_story/fetch_shipping_datastreams.sh "$WORK"

# Run the extractor (from the ks-gen repo root)
python3 scripts/audit_story/extract_ssg_rule_ids.py \
  --datastream alma8="$WORK/ssg-almalinux8-ds.xml" \
  --datastream alma9="$WORK/ssg-almalinux9-ds.xml" \
  --datastream alma10="$WORK/ssg-almalinux10-ds.xml" \
  --out-dir docs/audit-story/
```

Then update the version table above from the printed `package:` lines, and the
matching pins in `src/ks_gen/verify/ssg_version.py`.

Re-running on a bump rewrites `*-rule-ids.txt`, `*-stig-selected.txt`, and
`cross-distro-rule-id-diff.md` in-place — `git diff` shows what SSG changed.

`*-stig-selected.txt` is the subset of each distro's rules that the `stig`
profile actually selects (`<select selected="true">`). It exists because
existence is too weak a guard: a rule can be in the datastream and still never
run, and disabling one of those is inert (#61).

`*-fips-candidates.txt` is the subset of the stig-selected rules whose OVAL
check or shell remediation mentions FIPS, each line carrying the markers that
matched (`check:fips`, `fix:fips-mode-setup`, …). It is a "classify me" queue,
deliberately over-inclusive: a candidate is a rule someone must judge, not a
rule that must be disabled — `aide_use_fips_hashes` is on the list and passes
fine off FIPS. See `tests/test_fips_dependent_rules.py` (#67).

## Headline numbers (snapshot of 2026-12-24; AL8 SSG 0.1.83, AL9/AL10 0.1.82)

- AlmaLinux 8: **1702** rules
- AlmaLinux 9: **1540** rules
- AlmaLinux 10: **1073** rules (added 2026-08-11 for #58; the EL10 content is
  younger than EL9's, and its `stig` profile selects **473** of them)
- Shared across all 3: **937** rules
- AL9 ∩ AL10: **1001** rules (65% of AL9) — the alma10 re-export gambit holds
  for 13 of 15 rules; the 2 that diverge are documented in their rule modules
- AL8 ∩ AL9: **1472** rules (87% of AL8, 96% of AL9) — confirms the alma8
  re-export gambit from #121 phase 2: the alma9 `emit_tailoring` output
  is mostly directly valid on alma8

Full distro-only sets and pairwise breakdowns: `cross-distro-rule-id-diff.md`.

The extractor rewrites that file from whatever `--datastream` set it is given,
so always re-run it with **all three** at once — a partial run silently drops
the distros you left out.

Four mechanical guards run off these lists:

- `tests/test_rule_ids_exist_in_datastream.py` asserts every SSG rule ID
  referenced by a rule **exists** in its distro's list, so a stale pin or an
  upstream rename fails the suite instead of turning into a silent no-op on a
  live host.
- `tests/test_rule_ids_selected_by_stig.py` asserts every referenced ID is
  **selected by the `stig` profile**. This is the stronger property: #61 was a
  case where the IDs existed but were never selected, so the exception looked
  real in `exceptions.md` while the checks that actually fire stayed enabled.
- `tests/test_fips_dependent_rules.py` asserts the **converse**: every
  FIPS-dependent stig-selected rule is either disabled on a MODERN/FUTURE host
  or explicitly classified as passing anyway, with a reason. #67 was the gap —
  rules that cannot pass off FIPS stayed enabled, and one of them
  (`enable_dracut_fips_module`, then stig-selected on AL8) remediated a
  non-FIPS host into FIPS. AL8 stopped selecting it in 0.1.81.
- `tests/test_rule_ids_selected_by_stig.py` also asserts every `set_value`
  ks-gen emits targets a Value that **some stig-selected rule reads**, through
  its check (`check-export`) or its fix (`sub`), per
  `<distro>-stig-value-readers.txt`. #68 was the gap: `auditd_actions` set
  three Values on every distro, but no selected rule read any of them on
  alma10, nor `var_auditd_max_log_file_action` on alma8.

## stig-selected counts (snapshot of 2026-12-24; AL8 SSG 0.1.83, AL9/AL10 0.1.82)

- AlmaLinux 8: **397** of 1702 — 397 under 0.1.82, 392 under 0.1.81, 411 under
  0.1.74; the profile refines `var_system_crypto_policy` to plain `FIPS` again
  since 0.1.83, after `FIPS:STIG` in 0.1.81 and 0.1.82 (#90, #150)
- AlmaLinux 9: **481** of 1540 (488 under 0.1.81)
- AlmaLinux 10: **473** of 1073 (508 under 0.1.81)

AL8's 0.1.83 (#150) also raised `var_accounts_maximum_age_login_defs` from 60 to
180 days. It newly selects `audit_rules_privileged_commands_useradd`,
`configure_openssl_crypto_policy` and `configure_ssh_crypto_policy`, and drops
`fips_crypto_subpolicy`, `fips_custom_stig_sub_policy` and
`service_rngd_enabled`. On all three distros `sshd_set_idle_timeout` stopped
reading `var_sshd_set_keepalive`; on AL9/AL10 that came in a rebuild of 0.1.82.
ks-gen sets none of those values, so its output did not change.

0.1.82 (#112) left every crypto-policy target unchanged and moved no rule ID
ks-gen references. It newly stig-selects `crypto_policy_not_overridden` on
AL9/AL10, classified in `tests/test_fips_dependent_rules.py`: its check is
SCE-only and the AlmaLinux package ships no SCE scripts, so it reports
`notchecked` under any policy.

## Why pin downstream versions, not upstream

`oscap xccdf eval` at install time loads
`/usr/share/xml/scap/ssg/content/ssg-<distro>-ds.xml` from the
**installed `scap-security-guide` RPM** on the target
host — whichever version that distro shipped. ks-gen's `emit_tailoring`
references rule IDs that need to exist in **that** datastream, not in the
latest upstream release. So we pin against what's actually deployable today.

When a downstream bumps SSG, re-extract per the recipe above. If the diff
moves rule IDs that ks-gen rules reference, update the rules and bump the
versions in this file. `ssg-drift.yml` notices the bump for you, weekly, and
files an `ssg-drift` issue naming the changed files — a fetch failure fails
that job with a different message and never opens an issue, so a drift issue
always means real content movement.
