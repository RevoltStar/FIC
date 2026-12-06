# HANDOFF

## Current base / task

* main. G2-E base `fd0b497909713cef9b5c8d411620a947ed8ea34d`; accepted E2
  `20dc3a24fdc98f474b1a4043720b042ce94cfb00`, locale fix `33bd98eb9c796b9f805c1a65e2933520d9fdabc1`.
* Follow-up: invalid desired Grace must not block MFA release/uninstall or ordinary
  SSH operations. Completed by the commit containing this snapshot. No push.
  G2 complete within agreed scope; G3 remains a separate task.

## Accepted architecture / invariants

* Existing trusted capture retains optional parsed Grace: absent0, invalid nullopt.
  No fallback, second reader or desired repair. Authority/MFA status/SSH values/CAS
  remain mandatory independently. Full/companion MFA apply require valid Grace
  immediately after capture, before any SSH/System effect. Release/SSH paths ignore
  only Grace validity, retaining journal/ownership/phase/drain/fence proofs.
* Earlier G2 ownership, approved graph, helpers/root DM, generation/revision/T and
  System/SSH dual-owner contracts unchanged. Public registration still hidden.

## Completed / validation

* Production D13 standard builder: seven real v10 DEB PASS, frozen source snapshot.
  Root capture/coordinator/SSH regression PASS without internal SKIP. Relevant
  CTest20:19PASS/1systemd-native SKIP. Same final MutationJournal binary PASS nobody.
* Actual D12/U24/U26/ALTp11: changed dependency target built; root fixture PASS each.
  Python compilation, source drift[], diffcheck PASS. No full DE/auth matrix rerun.
* Native Debian13.8 VM: valid5 ENABLE, invalid61 apply/full-apply refusals preserve
  applied bytes/gen/revision and PAM/SSH bytes/inodes/PID; active compatible CLI4 PASS.
  Active invalid61 DISABLE PASS with drain; off-MFA CLI5 PASS with61 retained;
  valid5 re-ENABLE then invalid61 ordinary daemon remove/purge PASS:97/97 release
  groups, physicalfailed0; exact config/ENABLE/61+journal retained at remove and
  purged afterwards. No emergency/override in final accepted operations.
* Details, call-site table, tests/raw logs/source/package binding:
  docs/native-mfa-d13/grace-invalid/audit.md. Existing G2-E evidence remains historical.

## VM / limitations

* VM192.168.1.195 debian13m2/D13.8 restored:86files exact, original GDMactive/default,
  package lifecycleREMOVED/dpkgclean. libnotify-bin removed; no new accounts/task units,
  taskdir removed. Independent password SSH+sudo PASS; own mux closed afterwards.
  Original manual payload/TOTP and all old private baselines preserved.
* Failed first drain required recovery and emergency fixture cleanup, excluded from
  acceptance. User closed SSH; one residual old server session SIGTERM'd. A wrapper
  guard-name error after successful DISABLE was fixed and active DISABLE repeated
  successfully. Original FAIL evidence retained, full disclosure in audit.
* No blocker for this fix. Full G3 acceptance/enrollment/alternative routes/public
  registration remain outside this task. Do not start G3 without a new request.
