# G2-E work in progress

Base 0a60bf52a97d119e7d9d05a934c62bbe68dafe67. Exact E2 source snapshot:
[source-e2.json](source-e2.json). Seven real DEBs each v1/v2/v3 are identified by
the three package manifests. No push. Public MFA/Grace remain hidden.

| Defect | Cause | Solution / production call site | Regression | Status |
|---|---|---|---|---|
| Inactive updater backup blocks detach | Physical files treated as active roots | Shared PamConfiguration::readReferenceInventory in package hooks, incident verifier, SSH release and orphan inspection | Included/orphan/aliased backup negatives; old/new D13 reproducer | PASS |
| Stock GDM alternatives blocks inventory and SSH snapshot | Absolute aliases rejected without classification | Pinned read-only PamReferenceAlias; canonical SSH snapshot flag, no mutation admission | Old/new reproducer, dangling/unsafe/changed target and flag restrictions; actual coordinator ENABLE/DISABLE | PASS |
| Active upgrade overwrites private graph | Package payload and policy both own four files | Compiled templates + System-owned DATA_DIR files, existing witness/CAS create/remove | Renderer/rollback contracts; actual active v1→v2 | PASS |
| Active uninstall/purge | Required ordinary release and final detach | Existing prepare-uninstall / rollback-all / package scriptlets | Final v3 root local remove/purge scheduled, SSH drain | BLOCKED: reconnect still requests administrator OTP; local logs not yet accessible |
| Internal Grace value | Production publisher retained old/default value | E3 pending | Configuration/apply tests pending | NOT IMPLEMENTED |

## Actual E2 results

Final v1 pristine install and real coordinator ENABLE PASS. Actual active v1→v2
upgrade preserved all four active bytes AND inodes while replacing the installed
PAM module. Same session/trust/activation, normal reapply, PW/FULL/PW and logout
cleanup PASS. Real SDDM/KDE, LightDM/XFCE, GDM/GNOME X11 new initial FULL, seeded
first PW and subsequent FULL/PW PASS. Actual ssh.service four-case factor matrix
PASS with no graphical trust. Disable→enable old-trust rejection PASS. Actual
off-MFA v2→v3 upgrade PASS with no dedicated hooks/private envelopes. No backup,
stock alias or envelope repair was used in these accepted scenarios.

The first historical/manual baseline install required explicit conffile choice
and was not fresh-install acceptance. It was purged normally; subsequent final
fresh installs had no conffile options. Active remove/purge acceptance remains
unconfirmed: administrative master closed after local job and recovery timer
were armed; new SSH still asks OTP. User console recovery requested. Recovery,
if used, is an intervention and cannot count as successful ordinary uninstall.
Native JSON remains outside /tmp on VM under /home/admsys/fic-g2e/public pending
credential-scanned whitelist export. No screenshots, passwords or seeds exported.

## E2 automated validation

* Actual D13 affected target/daemon build PASS. One command then requested a
  nonexistent target; corrected rollback target build PASS. CTest7 PASS /one
  systemd-native SKIP (not a native package-manager acceptance substitute).
* Actual libpam/helper/backend regression59/59 PASS: 19 none,20 preauth-required,
  20 preauth-requisite. Real providers, factors, retry/admission/scope/release.
* Actual Debian12, Ubuntu24.04, Ubuntu26.04, ALTp11 four affected common tests
  each PASS. Shared scriptlets unchanged; no ALT MFA implementation claim.
* Earlier broad D13 CTest255 root PASS/4 SKIP/root DAC-dependent journal failure
  precedes final snapshot addition; final full build/CTest still required after E3.
* Source drift[] against final package inputs; git diff --check PASS.
* Raw logs gzip, original byte counts/SHA: evidence/e2-build-log-manifest.json.

Full G2 is not closed. Final E3 wiring, native uninstall proof, final broad
validation and VM cleanup remain. G3 full native acceptance is separate.

## Active uninstall follow-up: daemon locale defect

The failed final-v3 attempt is NOT acceptance. VM journal confirms normal remove
returned100 at prepare-uninstall preflight: package profile fic-mfa-before differed
from expected. Recovery timer fired at14:58:27; later manual invocation also ran.
The failure retained INSTALLED (preflight refused before UNINSTALLING). No ordinary
rollback/uninstall success is claimed. Original scanned evidence, including failure:
[e2-cycle1-public.tar.gz](evidence/e2-cycle1-public.tar.gz), SHA256
4ee7a6bdba66f0140550da201fd96c17b0580b23326ee5e8a27c46bc83f4e7ac.

The actual daemon sets global ru_RU.UTF-8; a native frontend had used default C.
profileText serialized integer Priority through the global locale, inserting
thousands grouping. An isolated custom numpunct regression fails before the fix
and passes after classic locale is pinned on that one serialization stream.
No profile comparison/ownership guard is relaxed; canonical package bytes remain
unchanged. Activation state already uses std::to_string, and envelope witness ids
are strings. The VM-only frontend now matches daemon locale to cover this gap.
Need supported-package upgrade of the recovered failed fixture, ordinary cleanup,
then a fresh acceptance cycle without manual repair. Final native acceptance
and VM restoration remain outstanding.
