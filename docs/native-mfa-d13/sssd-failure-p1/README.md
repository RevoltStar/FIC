# SSSD failure-path P1 — Debian 13

Environment: disposable `localhost/fic-d13-mfa-nss-runtime:local` container,
Linux-PAM package version in `libpam-version.txt`. Host PAM was not modified.
Only the dedicated SSSD scenario was run; no five-distribution matrix.

Reproduction inside the container (mount repository read-only as `/src`,
evidence directory writable as `/evidence`):

```sh
cmake -S /src -B /build -DFIC_TARGET_PLATFORM=debian-13
cmake --build /build -j2 --target fic_system_mfa_core_driver fic_mfa_auth_probe
export FIC_MFA_DRIVER=/build/tests/fic_system_mfa_core_driver
export FIC_MFA_AUTH_PROBE=/build/tests/fic_mfa_auth_probe
export FIC_MFA_PACKAGING=/src/packaging/deb
export FIC_MFA_SCENARIO=sssd FIC_MFA_STRATEGY=sssd
export FIC_MFA_EVIDENCE=/evidence/sssd
export FIC_MFA_SECRET=$(python3 -c 'import base64,secrets;print(base64.b32encode(secrets.token_bytes(20)).decode())')
python3 /src/tests/integration/pam-mfa-d13/system_mfa_native.py
```

The native failure probe models a failed stock SSSD provider using
`[success=N default=ignore] pam_deny.so`; it does not claim LDAP authentication.
It invokes the real `pam_faillock` and libpam dispatcher. Active topology
negatives use real generated common-auth with all MFA profiles still selected.
Both `sufficient authsucc` and `optional deny` must report SSSD topology conflict
from the production active verifier and absence verifier. Every common-auth
mutation is restored in `finally`, checked byte-for-byte, and verified again.
Stock `/usr/share/pam-configs/sss` bytes are checked after ordinary, partial and
mutation-then-error release.

Supported source semantics were inspected in Linux-PAM v1.7.0:

* https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_faillock/pam_faillock.c
  (`pam_sm_authenticate`: AUTHSUCC preserves successful check_tally result).
* https://github.com/linux-pam/linux-pam/blob/v1.7.0/libpam/pam_handlers.c
  (`sufficient`: success maps to DONE).
* https://github.com/linux-pam/linux-pam/blob/v1.7.0/libpam/pam_dispatch.c
  (DONE ends the stack with positive impression; DIE on PAM_IGNORE fails).

Generated stock/active common-auth and selected profiles are in `sssd/`.
The only FIC hook between SSSD and requisite deny is `include
fic-faillock-authfail`; preauth precedes password providers, authsucc and the
empty-password substack follow the priming permit. The route without a hook
is also admitted with success=1; with a hook it requires success=2.

Final result: **56 PASS / 0 FAIL / 0 SKIP**, recorded in `sssd/result.json`
and `run.log`. Host affected targets built successfully (`host-build.log`);
`pam_system_mfa_topology_tests`, `pam_control_flow_analyzer_tests`,
`rollback_executor_tests`, `pam_packaging_static_checks`: **4/4 PASS**
(`host-ctest.log`). No real LDAP/SSH/GUI authentication or broader matrix is
claimed. Before the final run, an added probe assertion was corrected from
PAM_AUTH_ERR (7) to PAM_PERM_DENIED (6) for the canonical authfail/DIE path;
the actual native rejection behavior was correct.
