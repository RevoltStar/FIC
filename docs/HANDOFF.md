# HANDOFF

## Current base / task

* Branch main; implementation commit `808d9fd9` (base `2d3703ab8129d5f3bb32ae47de255e5f3dfcf318`).
  G2-D implementation/native acceptance completed within documented scope.
  Evidence/HANDOFF follow in a separate local commit. No push.
* Authoritative result: `docs/native-mfa-d13/grace-g2d/audit.md`, exact code inputs
  `source-final.json`, seven final production DEBs `rc2-packages.json`.

## Accepted architecture / invariants

* Existing G1/context/System+SSH owners and live common-auth; root DM same-handle
  PAM data, no new daemon/helper/owner/DB. Public MFA/Grace policies remain hidden.
* Initial FULL → actual OTP receipt/auth-tail BOOTTIME candidate → known DM
  ESTABLISH after aggregate success → one-shot post-pam_systemd DirectOnly seed.
  Candidate/receipt alone are not aggregate success. No UID fallback.
* Initial handle owns exact boot/UID/SID/incarnation, removes on close/end even
  LightDM pam_end status0. Reauth handle never owns/deletes initial trust.
* GDM ignores reauth account/setcred failures: mandatory PW completion in auth-tail
  before pam_authenticate returns. FULL REINITIALIZE optional refresh proves
  aggregate authentication; no new account authorization semantics.
* Short context SH completion/write lease, EX activation publication/invalidation.
  Optional IO/clock/lease failure → FULL succeeds without trust; stamp0 preserves
  initial lifecycle ownership but forbids write. Never hold lease during input.
* Bounded existing service projections, original gates, symbolic FULL/GDM PASSWORD,
  session closure proof, existing provenance/CAS/witness/compensation/release.

## Completed / changed areas

* Root PAM module/lifecycle/catalog and existing common-auth adapter; DirectOnly
  retained through bridge rechecks; G1 lock metadata set only on new owned inode.
* System renderer/verifier/publication/auth graph for sddm/lightdm/gdm-password;
  root worker/module and session closure checks, known-worker graph drift denial.
* D13-only module build/install; actual DEB staging; module installed hash verified.
  Source/contracts/tests in fic, tests, docs/mfa-unlock-grace.md, system-mfa-d13.md.
* Native scripts/results/raw compressed logs/source/package manifests in grace-g2d.

## Validation

* Actual Debian13 full configure/build PASS; full CTest260:255 root PASS/4 native
  SKIP/one DAC-dependent MutationJournal FAIL root, same binary PASS nobody.
  Combined appropriate contexts256 PASS/4 SKIP. Assertions enabled (-O1, no NDEBUG).
  Production Release seven rc2 DEBs built separately by standard packaging script.
* Actual Debian12/libsystemd252 seven common/G1/bridge/root lifecycle tests PASS,
  including private D-Bus incarnation. Existing real-libpam Level C59/59 PASS.
* Host full build PASS; nonroot CTest259:244 PASS/14 SKIP/one root-only fixture
  refuses nonroot (root counterpart passed actual D13). git diff --check PASS.
* Actual SDDM/KDE, LightDM/XFCE, GDM/GNOME X11: initial -1/0/1 +unlock+cleanup27
  observations PASS; wrong factors/account/cache/late session failure15 PASS.
  Cancellation x3 PASS, but SDDM cancellation is pre-submit only.
* Final rc2 GDM/GNOME16 reauth cases +four authority cases PASS (real workers,
  factors, direct native session; no fabricated receipt/context). Final rc2 SDDM/
  LightDM initial seed PASS and six-case KDE/XFCE helper smoke each PASS.
* Exact final inputs and 14 rc1/rc2 DEB hashes checked; native credential-scanned
  export hashes verified. Raw compressed logs in evidence; no screenshot export.

## VM state

* Verified VM192.168.1.195/debian13m2 restored. Normal backend release, then real
  package rollback97/97 groups and normal purge; seven added deps removed.
* All77 baseline files match bytes/metadata; original GDM/stock alias restored;
  fixture user/credentials/new root module/PAM refs absent; dpkg audit empty;
  recovery disarmed, lifecycle REMOVED. Fresh independent TCP SSH and sudo PASS.
* Original manual FIC payload/OLD TOTP and prior private baseline preserved.
  Root-private baseline never exported; host PAM/SSH/DE untouched.
* No manual approval pending. Auto-review rejected screenshot transfer; continued
  with VM-local OCR +actual worker traces, image not transferred.

## Remaining / known bounds

* G2-E: stock absolute gdm-smartcard alias and unreferenced common-*.pam-old block
  package inventory. Cleanup used same-target relative alias and private quarantine,
  then restarted fenced UNINSTALLING daemon for ordinary purge retry. Original
  alias restored. Automatic uninstall without interventions NOT accepted.
* Additional G2-E: active rc1→rc2 upgrade overwrites private KDE/XFCE envelopes;
  reapply correctly fails partial graph, ordinary backend release/reapply recovers.
  Automatic active-MFA upgrade acceptance NOT passed; no force/adoption added.
* SIGKILL without PAM callbacks can leave physical orphan (forced fixture SID88);
  dead session fails G1. Preserved evidence; not normal cleanup acceptance/no GC.
* No full G2/G3 readiness, public registration, enrollment, Wayland/suspend/ALT
  native acceptance or alternative-route acceptance. Do not expand completed G2-D.
