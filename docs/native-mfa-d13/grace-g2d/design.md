# G2-D implementation plan

Base: 2d3703ab8129d5f3bb32ae47de255e5f3dfcf318, clean main.

## Accepted boundaries

Reuse G1 state/session/decision, G2 applied context and the existing System owner.
No initial-login UID fallback; root GDM uses DirectOnly with canonical PAM_USER UID.
No new helper, daemon, ticket store, owner, public policy or Primary clone.

## Source contracts checked before implementation

* SDDM 0.21.0+git20250502.4fe234b: PamBackend authenticate checks auth and account;
  openSession then calls PAM_ESTABLISH_CRED and opens the same PAM handle.
* LightDM 1.32.0 session-child: failed auth exits before credentials/session;
  PAM_ESTABLISH_CRED precedes pam_open_session. Failed open calls pam_end(handle,0).
  Its REINITIALIZE_CRED path without a command does not create an initial session.
* GDM48.0: authenticated→authorized→accredited states; establish-credentials chooses
  ESTABLISH for login, REINITIALIZE for reauth. GDM deliberately ignores account authorization and setcred
  failures for reauth. The aggregate success proved here is authentication
  (pam_authenticate); this does not add account authorization to GDM unlock. Therefore mandatory PASSWORD completion must occur in auth
  tail, before pam_authenticate returns; setcred is only aggregate-success evidence
  plus a refresh opportunity, not an enforcement boundary.
* VM matches Debian13, SDDM package -2 and GDM48.0-2. LightDM is absent; install the
  actual stock package for acceptance, never synthesize its PAM service. Current
  candidate is security update 1.32.0-6+deb13u1; source delta verified against the security Debian tar SHA256; active patches
  do not change the checked PAM lifecycle (details in lightdm-source.json).

## Minimal integration design

1. Root-specific module owns one pam_set_data context and unconditional cleanup.
   Begin resets attempt facts, preserving any initial-session lifecycle ownership.
   Worker proof uses root credentials, installed executable inode/metadata, host
   namespaces and the bounded service catalog; process name/TTY/environment alone
   confer nothing.
2. Existing common-auth FIC gate marks actual OTP stage for admitted root context.
   Auth tail is reachable only after the strict Google rule in the verified FULL
   graph. It records receipt and conservative BOOTTIME candidate after all service
   auth stages. No common-auth Primary clone or new OTP selector profile is needed.
3. Known DM setcred marks initial eligibility on ESTABLISH; only the post-systemd
   direct binding hook consumes it and writes G1 state. GDM REINITIALIZE refreshes
   only an admitted direct reauth context after actual receipt/aggregate lifecycle.
   Reauth cleanup never owns/removes the initial session's state.
4. Initial cleanup removes exact boot/UID/SID/incarnation on close/end, regardless
   of pam_end status. Repeated callbacks/candidates cannot start another window.
5. Root service projection adds begin/auth-tail/session roles, preserving original
   mandatory gates and live common-auth/session paths. Extend the existing bounded
   renderer/witness/CAS lifecycle only for these three existing DM services.
   Verify FULL plus GDM PASSWORD symbolic paths and post-pam_systemd ordering;
   fingerprint root services, session dependencies, module and worker resources.
6. Coordinate final trust publication with applied-state writers using a bounded
   root-private context lease at the existing activation state location. Preserve
   optional trust failures as authenticated-without-trust; no new DB/framework.
   Lock order: activation context then existing G1 store lease. Accepted helper
   writers use the same narrow completion boundary where necessary.

## Validation / operational constraints

Unit contracts first, then real PAM, full build/CTest, Debian12 common compatibility,
production DEB native SDDM/KDE, LightDM/XFCE, GDM/GNOME and cleanup. Test dependency
fixtures are not native proof. Host PAM/SSH/DE untouched; VM baseline/recovery before
runtime changes. Existing package alias/backup limitations remain G2-E.
