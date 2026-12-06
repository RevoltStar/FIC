# HANDOFF

## Current base / task

* main; accepted G2-D base `0a60bf52a97d119e7d9d05a934c62bbe68dafe67`.
* G2-E attachment c9a4f517: E2 code checkpoint committed locally, no push. E2
  native active uninstall still blocked; full G2 NOT closed. Continue E3 wiring
  while awaiting VM console recovery, then finish native acceptance and cleanup.

## Accepted architecture / completed

* E2 read-only PamConfiguration inventory shared by four consumers; five stock
  updater backups non-roots unless included/aliased; canonical GDM alternatives
  chain pinned read-only. General mutation resolution/CAS unchanged.
* SSH controlled snapshot flag only canonical ssh.service+/etc/pam.d Directory;
  flattens gdm-smartcard only in private image; live alias unchanged.
* Active four KDE/XFCE envelopes now DATA_DIR; compiled immutable templates.
  Existing System owner/witness/CAS exclusive creation and durable deletion.
  Package contains empty trusted parent dirs only; no upgrade release/repair.
  No experimental-layout migration. Existing KDE override/root-DM rules retained.
* Targeted actual D13 daemon/affected targets/rollback build PASS, CTest7 PASS /
  one systemd-native SKIP. Real-libpam59/59 PASS. Actual D12/U24/U26/ALTp11 four
  common tests each PASS. Final full D13 configure/build/CTest root+nobody required
  after E3 (interim old full run has root DAC-only Journal failure and4 SKIP).
* Three sets seven final DEBs each v1/v2/v3 and exact source/package manifests:
  docs/native-mfa-d13/grace-g2e. Source drift[]. Raw logs gzip with SHA/counts.
* Production/native source list fixed; guarded VM-only coordinator frontend
  uses actual authority, main journal and daemon.lock; never installed/public API.

## VM current state / native evidence

* VM195/debian13m2/D13.4; private baseline86 files at /root/fic-g2e-baseline.
  Preserve old G2/G2D baselines/manual payload/TOTP. Task fixture ficg2e UID1002.
* Completed E2 final packages: fresh v1, active v1→v2 upgrade (four active bytes AND
  inodes preserved, actual PAM module replaced), normal reapply, KDE/XFCE/GNOME X11
  initial FULL + PW/FULL/PW + logout cleanup. SSH actual service factors matrix4
  PASS, no graphical trust. Disable→enable old-trust invalidation PASS, normal
  disable again PASS, off-MFA v2→v3 upgrade PASS with no hooks/private files.
  Final v3 re-enabled for active uninstall (generation25982039205091/revision7/Grace5).
* Final v1/v2/v3 seven DEBs each and manifests exist; source-e2.json matches all
  production inputs (drift[]). Raw package/cross-test logs compressed under evidence.
  JSON native evidence is STILL VM-only /home/admsys/fic-g2e/public; credential scan
  before exact whitelist export required. Never export screenshot/private baseline.
* BLOCKER 2026-12-06 ~15:00 MSK: active remove/purge attempted by local root unit
  fic-g2e-active-remove, with fic-g2e-ssh-guard timer180s armed and main master closed.
  Reconnects still request OTP for admsys (no administrator OTP fixture). No result
  JSON/journal accessible; do not claim remove/purge PASS or guard ran successfully.
  All local SSH attempts canceled. HostKeyAlias .196 on actual IP .195 is expected.
  User saw GUI verification-code prompt; future fresh SSH MUST use
  SSH_ASKPASS_REQUIRE=never +TTY and original provided password via stdin, not GUI.
* User recovery question pending: in VM console execute
  sudo python3 /home/admsys/fic-g2e/vm/transition_native.py emergency-ssh
  and report sudo cat /home/admsys/fic-g2e/transition-purge.json. Manual emergency
  restoration is NOT acceptance. Inspect local transition/remove/purge logs AND
  journal for fic-g2e-active-remove / fic-g2e-ssh-guard; diagnose then rerun ordinary
  active uninstall from clean supported state with NO repair in accepted scenario.
* New transition script splits normal apt remove/purge, verifies retained desired
  ENABLE + journal/.initialized and absent main ELF between them, then persistent
  pair purge. Script deployed before attempt. No production source changed.
* E2 real-libpam59 running fic-g2e-real-pam-e2 container, /tmp/fic-g2e-real-pam-e2;
  59/59 PASS (19 none +20 required +20 requisite). E2 targeted D13 daemon/affected targets built;
  command requested nonexistent unrecorded_resource_inspection_tests at the end,
  corrected to rollback_executor_tests in fic-g2e-e2-contract-tests; CTest7 PASS/1 systemd-native SKIP,
  /tmp/fic-g2d-d13-build/g2e-e2-ctest.log.
* E2 uncommitted; E3 code not started. Documentation resource contracts updated.

## E3 implementation plan / remaining

* No E3 code yet. Follow existing configuration authority/ModuleConfigFileHandler,
  parseUnlockGracePeriod default0 and -1..60, sole IDENTITY_ACCESS.conf internal
  companion value. Public MFA/Grace unregistered. Inspect handler semantics:
  ConfigFileHandler ignores ANY line containing # and first duplicate wins;
  ModuleConfigFileHandler::setPolicyValue adds status=DISABLE if absent. Do not
  invent a second parser/independent Grace mode/public command/permanent file.
* Pass validated desired value via captureMfaConfiguration -> unified coordinator
  -> PamSystemMfaTransactionOptions -> existing applied publisher. Duration-only
  apply must preserve graph/PAM bytes+inodes/SSH PID/gen/full timestamp; revise
  applied revision only. Preserve desired/applied separation and lease/CAS errors.
  Examine noteGracePeriod versus publishApplied; unchanged verified topology may
  retain old applied value on publication failure, never report new value applied.
* Add production-callsite/configuration path tests (not only store unit tests),
  default/range/hidden catalog, off-MFA latest desired on ENABLE, revision/gen/
  timestamp/idempotency/failure/in-flight/route exclusions. Native final packages
  via standard D13 builder, real config frontend (not manual applied writes).
* Finish active ordinary remove/purge proof, exact credential-scanned VM JSON
  whitelist export, final actual D13 full +affected cross +realPAM validations,
  concise docs/audit/results and E3 local commit. No push/G3 expansion.
* Final cleanup only after normal backend/package release: restore86baselinefiles,
  originalGDM, removefixture/newdeps/recovery/transient units; preserve oldbaselines/
  manualpayload/TOTP; fresh independent TCP SSH+sudo. Host PAM/SSH/DE untouched.

## VM access / operations

* IP195 hostname debian13m2; fingerprint unchanged
  SHA256:hszqMMHc71woDUYlYHtAyy0q7h7Mss5X+4XBe1ayZ7w. Use -F /dev/null
  -o HostKeyAlias=192.168.1.196 -o StrictHostKeyChecking=yes.
* No working master now. Fresh SSH: SSH_ASKPASS_REQUIRE=never, tty=true, original
  supplied password via write_stdin; NEVER BatchMode on fresh password connection.
  After recovery use ControlPath=/tmp/fic-g2-control ControlPersist3600. Existing
  master requests may use BatchMode. No administrator OTP fixture: do not guess.
* Release requires zero SSH children. Root local transition script waits70s, then
  normal action. Arm temporary guard180s BEFORE close master; no new SSH until
  release completes (premature authentication may prevent drain). On recovery
  inspect unit logs/transition-remove.log and transition-purge.json first.
* VM scripts /home/admsys/fic-g2e/vm; baseline /root/fic-g2e-baseline root700.
  Separate60min recovery timer/boot recovery armed, emergency marker statusUNKNOWN
  after lostaccess; previously absent. Do not silently erase marker to count PASS.
* /home disk~1.9GBfree; build artifacts in/tmp. Task stopped containers/images may
  be removed selectively; never prune unrelated userimages.

## Latest unblock / locale finding (supersedes old access blocker above)

* SSH recovered, active mux /tmp/fic-g2-control works. User reports working SSH;
  verified password TTY connection. Emergency marker EXISTS, recovery timer inactive.
* Root active-remove log: apt remove returned100 at prepare-uninstall preflight,
  System package profile differs; lifecycle remains INSTALLED. No active uninstall
  PASS. Timer fired14:58:27 and manual emergency invoked15:02; preserve marker.
* Reproduced actual cause: daemon global ru_RU.UTF-8 groups profile Priority numbers.
  PamSystemMfaTopology::profileText now imbues classic locale. New custom numpunct
  test FAIL before /PASS after. Need separate focused E2 follow-up local commit.
* Original cycle1 native13 public JSON exported after on-VM credential scan:
  evidence/e2-cycle1-public.tar.gz (failure included). Never re-label it PASS.
* E3 implemented/uncommitted; capture/validation/coordinator/options/applied publisher;
  defaults/internalhidden tests,68 realPAM outcomes PASS (59 existing+9publisher).
  Actual D13 full build PASS,255rootPASS/4SKIP/journalDACfail; nobody complement PASS.
  Four actual cross-platform5tests PASS. Last diagnostic change also built and
  repeated (cross final logs need check). E3 v4/v5 DEBs built but obsolete afterlocale
  fix; build v6/v7 with final source, not native tested yet. VM-only driver must be
  rebuilt after locale mimic change. Native grace_configuration.py phases ready,
  NOT executed. Need add/commit docs scripts explicitly (*.py globally ignored).
* Current VM recovered /etc/PAM/profiles to original baseline but retained FIC main
  journal/owners and package payload. Need install fixed daemon via supported new
  package (conffile recovery may be necessary ONLY for this failed fixture), normal
  cleanup, archive old emergency marker with explicit failed-cycle provenance, then
  fresh acceptance. Do not silently erase marker or count emergency as acceptance.
