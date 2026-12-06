# HANDOFF

## Current base / task

* main; accepted base `0a60bf52a97d119e7d9d05a934c62bbe68dafe67`.
* G2-E.2/E3 completed. E2 `20dc3a24fdc98f474b1a4043720b042ce94cfb00`, locale follow-up
  `33bd98eb9c796b9f805c1a65e2933520d9fdabc1`; E3 is the commit containing this snapshot.
  No push. Stop here; G3 is a separate task.

## Accepted architecture / invariants

* Bounded shared read-only PAM inventory; five standard updater backups are not
  roots unless referenced; stock GDM alternatives pinned read-only. Mutation/CAS
  unchanged. Four active KDE/XFCE envelopes exclusively System-owned DATA_DIR;
  packages install only empty parents, compiled templates. No upgrade release/repair.
* Canonical profile renderer uses classic locale; actual daemon sets ru_RU.
* Hidden internal mfa_unlock_grace_period.value default0/canonical -1..60 through
  trusted existing module reader/CAS. mfa_required sole enable gate.
  Full coordinator -> System options -> existing publishApplied(value).
* Duration-only applyMfaUnlockGracePeriod in existing coordinator proves SSH
  ownership/inputs and existing applied System identity/graph, then existing
  noteGracePeriod EX lease/CAS. No PAM writes/SSH restart/new activation proof.
  Value change preserves generation/T, revises revision; no new backend/owner.
  Desired save != applied; publication failure reported, old unchanged applied kept.

## Completed / validation

* Actual D13 full build PASS; full CTest260 root255PASS/4systemdSKIP/1DAC-only
  MutationJournal failure; same final binary PASS nobody =>256PASS/4SKIP.
* Actual real-libpam74PASS; D12/U24/U26/ALTp11 six affected tests each PASS.
  Python compilation, source/test snapshot drift[], diffcheck PASS.
* Real final DEB v8/v9 (7each). Active v7→v8/off v8→v9 upgrades PASS, live graph/
  session preserved. Final fresh v9/default0/off companion/ordinary purge PASS.
* KDE/GNOME X11/XFCE actual configuration/apply:0/-1/positive/increase/decrease,
  publication refusal/retry/invalid/idempotency/T preservation/logout PASS.
  GDM in-flight revision refusal, DISABLE→ENABLE oldtrust rejection and SSH4 PASS.
* Actual daemon ordinary active remove97/97 release groups/physicalfailed0,
  retained ENABLE/config/journal pair; ordinary purge removed persistent pair PASS.
* All evidence/raw logs/source manifests in docs/native-mfa-d13/grace-g2e/.
  Detailed final table, interventions, limits: audit.md. Private baseline never exported.

## VM / remaining

* VM192.168.1.195 debian13m2/D13.4 restored after normal package purge:86 baseline
  files exact, vendor KDE unchanged, original GDM active/default, REMOVED/dpkgclean.
  Fixture/deps/recovery units/taskdir removed, independent password SSH+sudo PASS.
  Old manual payload/TOTP/private G2/G2D/G2E baselines preserved.
* Failed cycle1 locale bug required emergency recovery/cleanup; archived separately
  and excluded from acceptance. Cycle2 successful, no emergency/override. SSH drain
  required user closing all connections. Full disclosure/evidence in audit.md.
* No G2-E blocker. Public registration/enrollment remain hidden/outside scope.
  G3 full native matrix incl suspend/resume, other GNOME protocols/Wayland and
  extended failure/lifecycle combinations remains separate; do not claim release-ready.
