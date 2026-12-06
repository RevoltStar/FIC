# HANDOFF

## Current base / task

* main. Implementation commits `2d86d82af39cc320fe2b661e170e6de8f2d59f59`
  and `da3369de2095648833095301bd0688691d98b1d7`; validation/docs follow locally.
  No push. Starting base was clean `4e8d77415603cf31e87f543989eac60b6c1d45e1`.
* G2-B/G2-C stabilization completed, including user-approved policy-owned KDE override.
  Public MFA/Grace registration stays hidden; G2-D excluded.

## Accepted architecture / invariants

* One privileged full PAM transaction, live common-auth, G1 predicates/store,
  activation identity/generation/revision/CAS, existing System/SSH owners and tmpfiles.
* Existing common-auth gate stays OTP-only; new outer uses explicit transaction role.
* Helper owns receipt/context through same-process PAM_CONV; Linux-PAM forbids
  application pam_get_data. Root modules prove installed SUID inode/credentials.
* Bounded KDE/XFCE service gates inside private graphs; symbolic FULL/PASSWORD proof.
  Existing System owner publishes/restores projections through CAS. Stock vendor KDE
  remains untouched; exclusive /etc override has provenance and conditional unlink.
* Unknown closure denies transaction. Mandatory completion precedes result; optional
  cache failure does not invalidate correct full authentication. OTP lane after input.
* Durable invalidation before NEW activation/release. Missing/unmanaged outer requires
  pristine private proof; private durability barrier precedes witness removal.

## Completed / changed areas

* Adapter/helper/shared transport, receipt/completion/session provenance, bounded
  renderer/publication, System semantic/lockout verifier and production coordinator.
* Process/contract/native PAM tests; source manifests, DEB inspections, native GUI
  results and audit: `docs/native-mfa-d13/grace-stabilization/audit.md`.
* Updated `docs/mfa-unlock-grace.md` and `docs/system-mfa-d13.md`.

## Validation

* Full Debian13 configure/build PASS; full CTest258: 253 root PASS, 4 systemd native
  SKIP, one DAC-dependent Journal fixture fails as root and PASS as nobody.
  Combined 254 PASS / 4 SKIP; logs rc3-validation. No unresolved production test failure.
* 32 production client/server process exchanges + framing, 4 completion compositions PASS.
* Final actual PAM: 59/59 observations PASS, 48 real auth verdicts, old/new topology,
  disabled/preauth_required/preauth_requisite, retry after failure without external
  reset, admission/registration/release/account-scope refusal. No invented XFCE account.
* Native KDE X11/XFCE X11: rc1 full matrix17 each PASS; final .3 DEB smoke6 each PASS.
  Native real-EACCES invalidation fence PASS, no PAM effects; .2→.3 package upgrade PASS.
* Seven production .3 DEBs in ignored `dist/grace-stabilization-rc3`; metadata/hashes
  rc3-packages. Exact code source manifest source-rc3.json. No credentials exported.
* Debian12/libsystemd252 actual common/G1 build +7/7 PASS including private D-Bus.
  Ubuntu26.04 actual common build +6 PASS, incarnation SKIP (no dbus-daemon).
  These common sources did not change in the final System-release fix.
* git diff --check PASS; host PAM untouched. Disposable containers/cache removed.

## VM / limitations / remaining

* VM192.168.1.195: final purge succeeded after97/97 resource groups released.
  All77 baseline files match; original manual /opt/fic, /usr/libexec/fic and OLD
  TOTP data restored. Test packages/user/generated credentials removed, GDM active,
  original alias restored, recovery disarmed; lifecycle REMOVED intentionally remains.
  Fresh independent SSH TCP login + sudo PASS. Private baseline never left VM.
* Existing package inventory limitations, NOT fixed here: stock absolute gdm-smartcard
  alternatives alias is rejected; pam-auth-update *.pam-old backups retain FIC refs.
  Cleanup temporarily used same-target relative alias and quarantined only proven
  unreferenced backups root-privately before ordinary purge, then restored baseline.
  This is not a claim of unmodified stock-GDM package-remove acceptance.
* Auto-review rejected recursive GUI evidence transfer. Exact JSON results were
  schema-checked/scanned against actual private credentials before copying; screenshots
  stayed on VM. No permission remains pending.
* No new G2-D initial-login seed/GDM reauthentication, whole G2/G3 readiness, Wayland,
  suspend/resume or ALT native claim. Remaining G2-E/G3 and public registration are
  separate tasks. Native source/build artifacts remain in admsys's test directory.
