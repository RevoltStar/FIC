# Debian 13 Google TOTP topology and StructuralEffective proof

The internal production System MFA contract is documented in
[system-mfa-d13.md](system-mfa-d13.md). Staged SSH uses the dedicated SSH
renderer in `PamMfaTopology`. The Debian 13 registry exposes
`IDENTITY_ACCESS/PAM/mfa_required` and its [Grace parameter](mfa-administration.md).
[Current local-only acceptance](native-mfa-d13/local-only/README.md).

## Legacy D13-2 standalone research renderer

D13-2 supplies the legacy C++ renderer and verifier in `PamMfaTopology`.
The renderer returns a disabled-by-default `pam-auth-update` Additional
profile with `auth substack fic-mfa`, a neutral slot, and a mandatory slot.
The mandatory slot uses `pam_succeed_if` to reject a slash in `PAM_USER`
before that name is expanded in the credential filename. The Google TOTP
rule uses `[success=ok default=die]`. Only success contributes to the
parent authentication stack and every other result, including
`PAM_IGNORE`, records failure. `ok` lets subsequent rules run. A previous
required failure survives a successful OTP. A substack counts as one
element for jumps from its parent and confines its own `done` and `die`.
See [Debian PAM control syntax](https://manpages.debian.org/trixie/libpam-runtime/pam.conf.5.en.html),
[Debian pam-auth-update](https://manpages.debian.org/trixie/libpam-runtime/pam-auth-update.8.en.html)
and the [Debian Google Authenticator sources](https://packages.debian.org/source/trixie/admin/google-authenticator).

## PROVEN_STATIC

`verifyDebian13Mfa` reads one explicitly selected Debian 13 PAM service
from the existing FIC authentication scope. It requires the effective
`common-auth` route and one canonical MFA substack. Candidate mode
substitutes the mandatory rules for a trusted neutral slot in memory.
Installed mode requires the effective mandatory rules on disk. Both
validate graph sources, the module paths, the rule arguments and the
credential directory. Unknown routes, missing or duplicated slots and
unsupported includes fail closed.

The verifier uses the shared PAM control-flow analyzer. It requires
evidence of a successful primary followed by a successful factor on
every successful path, and a possible two-factor success for each
declared route. An independent local run models a blank password and
requires every outcome to fail. This recognizes strict `pam_unix` and
the effect of the D13-1 guard when present. `sufficient`, `done` and
numeric jumps are evaluated in the effective graph. `reset` is outside
the supported MFA controls.

The supported domain route has the Debian `pam_sss.so use_first_pass`
Primary, one LDAP identity and authentication domain over verified TLS,
fully qualified names, `shadow: files` and `passwd: files sss`.
The SSSD NSS password field must stay locked (`*`, the remote LDAP
default), including any per-domain override. `pam_unix` therefore
cannot treat the passwd record from SSSD as a password hash or ask
another shadow provider for a credential.
Local accounts cannot occupy the qualified namespace. SSSD certificate
and passkey authentication, password caching and cached authentication
are disabled. The proof uses the trusted SSSD main file and drop-ins.
Debian 13 grants group read at SSSD startup, with root remaining owner
and group. Evidence describes the on-disk snapshot, so an application
must load that PAM stack and the SSSD responder must use the proven
configuration. [Debian pam_sss](https://manpages.debian.org/trixie/libpam-sss/pam_sss.8.en.html),
[Debian sssd.conf](https://manpages.debian.org/trixie/sssd-common/sssd.conf.5.en.html).

### NSS with libnss-systemd and SSSD

Installing `libnss-systemd` on clean Debian 13 added `systemd` after
`files` in `passwd`, `shadow` and `group`. Installing SSSD afterwards
appended `sss` to all three. The proven mixed password route can retain
both modules in `group`. Group resolution does not establish primary
password evidence.

Both `passwd: files systemd sss` and `passwd: files sss systemd`
are unsupported with SSSD. The first can select a UserDB record before
SSSD and the second can fall back to one when SSSD lookup fails. The
module accepts names containing `@`, so a qualified name alone does
not prove its source. The mixed route also rejects `systemd` in
`shadow`, where UserDB can supply password hashes. Ordinary users
from `files` are covered. DynamicUser and synthesized identities,
systemd-homed and arbitrary UserDB services or drop-ins are outside
the mixed password proof.
[Debian nss-systemd](https://manpages.debian.org/trixie/libnss-systemd/nss-systemd.8.en.html),
[systemd 257.13 NSS lookup](https://github.com/systemd/systemd/blob/v257.13/src/nss-systemd/nss-systemd.c),
[systemd 257.13 name validation](https://github.com/systemd/systemd/blob/v257.13/src/basic/user-util.c).

The credential contract is a root-owned mode-0700 directory
`/etc/security/fic-mfa`, with single-link root-owned mode-0600 files
named `totp-${USER}`. The admitted format contains a 32-character
uppercase Base32 seed and the TOTP mode marker. The module reads it as
root and prompts separately for the code. A user without a registration
is denied by PAM. The structural proof allows an empty directory and
does not attest enrollment for any user. [Debian Google Authenticator manpage](https://manpages.debian.org/trixie/libpam-google-authenticator/pam_google_authenticator.8.en.html).

## PROVEN_NATIVE

The [container gate](../tests/integration/pam-mfa-d13/README.md) calls
the legacy verifier and Debian Linux-PAM with the `login` service.
It exercises real `pam_unix`, LDAP-backed `pam_sss`, and
`pam_google_authenticator`. Deterministic test PAM statuses supplement
the real provider cases. The tested FIC-owned faillock hooks count a
wrong primary. A wrong OTP after a correct primary is denied without
adding a faillock failure. D13-1 and faillock can be reapplied with the
canonical experiment attached.

With both NSS modules installed, the gate verifies the mixed password
route and runs the local and LDAP matrix. It repeats the native matrix
for both unsupported passwd orders with `shadow: files systemd` to
observe the fixture accounts. Those results cover only the tested
accounts and do not establish namespace separation. Missing and
corrupt TOTP registration cases supply the same valid code as their
preceding successful call and restore the registration. The
conversation error is a separate case.

## D13-3A topology and SSH evidence

| Implementation | Local-only | Attachment and successful path |
|---|---|---|
| Production System MFA interactive | Yes | Shared before/guard/after profiles. Local uses Unix and TOTP. Domain uses verified SSSD password authentication |
| Production System MFA single-input | Yes | Shared profiles select the single-input route. Local uses Google `forward_pass` and Unix. Domain passes the complete password token to verified SSSD |
| Production `SshStagedAuthentication` | Yes | Dedicated `fic-sshd-mfa` auth substack. Local continuation requires TOTP. Domain continuation requires a verified preceding OpenSSH method and the NonLocal subject gate |
| Legacy standalone `InteractiveTwoPrompt` | No | D13-2 `fic-mfa` research hook. The factor follows a successful Unix or supported SSSD primary |
| Legacy dedicated `SingleInputForwardPass` | No | Historical `xrdp-sesman` renderer for the `fic-mfa-forward` substack. Google `forward_pass` obtains the token for the Unix or SSSD primary |

The legacy forms and their Candidate/Installed verification APIs are retained
for the native research probe. Production System MFA uses
[`PamSystemMfaTopology` and its shared profiles](system-mfa-d13.md).
Production staged SSH uses the separate dedicated renderer in
`PamMfaTopology`. The legacy `xrdp-sesman` renderer does not establish a
production XRDP authentication route.

The dedicated verifier binds a canonical body byte-for-byte to the expanded
substack and projects a neutral candidate in memory. In the legacy
single-input proof, the primary consumes the token from successful Google
`forward_pass`. Scratch and HOTP credential formats remain excluded.

`pam_fic_ssh_stage.so` is compiled as a Debian 13 PAM module, with
only `pam_sm_authenticate` and `pam_sm_setcred` exported. It takes no
arguments and requires the `fic-sshd-mfa` PAM service. It uses the
PAM handle's environment. The tested OpenSSH revision is
`1:10.0p1-7+deb13u4`. Version-0 evidence is bounded to the exact
record forms below. The staged graph assumes OpenSSH has proven the
two allowed SSH chains, including the signature when required.

| `SSH_AUTH_INFO_0` at auth | Result | Meaning |
|---|---|---|
| Present, empty | `PAM_SUCCESS` | First password stage; skip the continuation rules |
| Exactly `password\n` | `PAM_AUTH_ERR` | Prior password; enter the continuation branch |
| Exactly `publickey ssh-ed25519 <blob>\n` with canonical 68-character base64 and the Ed25519 wire header and length | `PAM_AUTH_ERR` | Prior verified Ed25519; enter the continuation branch |
| Missing, invalid, unknown identity, or PAM API failure | `PAM_SERVICE_ERR` | Abort |

The selector computes the result before deleting `SSH_AUTH_INFO_0`
with `pam_putenv`. The return value is released only after successful
deletion and a bounded NSS lookup of the PAM identity. The lookup
checks identity existence. SSH remains the authority for any prior
authentication method. The result of deleting evidence is never returned directly.
A failed nonempty publication by OpenSSH cannot recover a previous
empty value after that value has been consumed. The provider records
neither credentials nor key blobs. `pam_sm_setcred` validates the
service and argument contract and returns `PAM_IGNORE` without reading
or consuming evidence.

The stage control uses
`[success=N auth_err=ignore ignore=ignore default=die]`. The renderer
sets `N` to skip the entire continuation, including the optional
faillock and mixed identity rules. Local continuation terminates the
substack when TOTP succeeds. The mixed Domain branch completes after
the canonical NonLocal gate. Password success jumps to the explicit
permit barrier; missing Primary reaches requisite deny.
The shared name guard has `[success=ignore ignore=ignore default=die]`.
Linux-PAM can use the current result in setcred when there is no
cached auth chain. The mapping handles `pam_succeed_if` returning
`PAM_IGNORE` in setcred while preserving the slash rejection in auth.
Google `PAM_IGNORE` still fails. The conditional graph proof checks
first password, prior successful method, and invalid stages. It
does not authenticate an SSH key or verify the server process.

### Historical D13-3A validation and limits

- **PROVEN_UNIT / PROVEN_STATIC** — the built module's PAM ABI and
  evidence grammar, consumption, return codes, and failure on removal
  error. The topology checks cover deterministic rendering and reject
  mutated graphs.
- **PROVEN_NATIVE_PAM** — full `login` and dedicated forward-pass PAM
  lifecycles, actual Google TOTP and UNIX/LDAP Primary, registration
  failures and a pre-existing token fixture. The forward-pass gate
  exercises the PAM conversation without starting xrdp.
- **PROVEN_NATIVE_SSH** — the dedicated test service on Debian 13
  OpenSSH, true client sessions for both methods and both identity
  sources, no remote command or open session on negative routes,
  retries, and injected publication, consumption and setcred errors.
- **NOT_TESTED** — production SSH runtime proof, ownership and package
  detach for MFA, a new LightDM GTK or xrdp end-to-end run with this
  renderer, and other greeters.
- **UNSUPPORTED** — bare SSH methods, other SSH evidence formats,
  other distributions, mixed NSS routes rejected in D13-2, alternative
  providers and HOTP/scratch paths.

The current production SSH and package lifecycle evidence is indexed in the
[local-only acceptance matrix](native-mfa-d13/local-only/README.md).

### Debian 13 verified SSH backend

The explicit MFA request verifies exactly the two ordered chains
`publickey,keyboard-interactive:pam` and `password,keyboard-interactive:pam`
in either alternative order. It requires `UsePAM yes`,
`PasswordAuthentication yes`, `PubkeyAuthentication yes`,
`KbdInteractiveAuthentication yes`, `PermitEmptyPasswords no` and
`PAMServiceName fic-sshd-mfa`. The closure refuses conditional settings
of these fields and conflicting Includes before `sshd -t` and
`sshd -T -C`. See the [SSH adapter contract](ssh-verified-activation-adapter.md).

The staged service supports the FIC-owned `preauth_required` and
`preauth_requisite` strategies. The password stage and Local continuation
use the same faillock provider and configuration. The SSH-specific
control `[success=ok default=die]` rejects `PAM_IGNORE` on those paths.
The password jump skips the entire continuation, including the terminal
deny used where a faillock tail is present. In the mixed route only a
verified previous method and a canonical NonLocal classifier can reach
domain continuation without the factor.

Only the password branch reaches the existing authfail slot. An OTP
failure leaves the password tally intact, and a password-stage success
does not clear the tally while OTP is outstanding. The existing account
slot retains its handling after final authentication. The SSH proof
requires the legacy and dedicated account/session routes and the incident
account gate on the target. `authsucc` remains unsupported by unified MFA:
there is an explicit refusal before adapter admission or journal prepare, with
no automatic strategy conversion. System PAM core support for authsucc does
not imply support for every composition with standalone empty-password guards.

An Applied private SSH owner pins faillock presence and strategy, even while
System PAM is not yet active. Ordinary lockout apply/release cannot change that
contract: disable MFA first, change lockout, then enable MFA again. Reapply of
the unchanged strategy and ordinary parameter updates remain allowed. The
identity -> SSH -> PAM lock order is shared with the coordinator. Pending
SSH ownership is RecoveryRequired rather than authority to change faillock.
The guard also covers System-only partial DISABLE: a saved DISABLE and a
released SSH owner do not release an active System owner. Presence/strategy
changes are refused before journal prepare or physical mutation. Unchanged
reapply requires Applied System ownership, its existing domain proof, the full
active topology proof and a match with the actual current faillock strategy.
Ordinary parameters retain composite verification. After both owners are
released, normal strategy changes resume. Native regression evidence:
[System-only faillock guard](native-mfa-d13/system-only-faillock/README.md).


Dedicated password-stage pam_sss uses
`[success=N auth_err=ignore user_unknown=ignore default=die]`: unavailable/error
providers do not reach password-failure accounting; unsuccessful password
providers still do. The OTP stage does not invoke pam_sss authentication.
Stock sss profile bytes remain unchanged. Real LDAP/SSSD outage and cache
semantics, compatibility and native evidence:
[compatibility follow-up](native-mfa-d13/compatibility-followup/README.md).

The Debian 13 FIC package includes `pam_fic_ssh_stage.so` in the platform
PAM module directory. First-activation preflight can validate the rendered
`fic-sshd-mfa` service and `fic-mfa-ssh-auth` slot in memory before either
file is published. It uses the trusted stock `sshd` PAM service as the
source of the inherited account, password and session routes.

### Unified internal MFA lifecycle

The sole desired-state authority is `IDENTITY_ACCESS/PAM/mfa_required` in the
trusted `IDENTITY_ACCESS.conf`. Only proven server absence (package inventory, no
server artifacts and no SSH owner) permits System-only operation. A stopped
server is still installed. Installing SSH requires a new apply. There is no separate
user SSH MFA policy, NET status, migration or dual-read. `NET.conf` remains the
source of ordinary SSH settings. The historical SSH journal owner identity is
retained only as an internal backend identity.

`PamMfaCoordinator` drives the existing SSH transaction and the existing system
PAM transaction. Enable runs SSH first, System PAM second, then captures a fresh
SSH input closure and repeats verified runtime proof. System PAM publication
changes common-auth, so the first SSH snapshot cannot be reused. Dedicated SSH
auth replaces common-auth; inherited account/session routes stay intact. The
stage selector and exact PAM topology prevent a second TOTP prompt.

Disable performs read-only ownership/release preflight, durably saves unified
DISABLE with CAS, releases SSH, proves physical absence and acknowledges its
AwaitingDisable record, then releases system PAM via RollbackExecutor. Save
failure never releases a backend. SSH release or ACK failure preserves its
journal and stops before PAM release. A subsequent DISABLE can finish proven SshReleased/AwaitingDisable phases,
even if status is already DISABLE. This does not imply automatic recovery of
PreparingEnable/PreparingRelease, unknown effects, failed runtime admission or
unproven ownership: those remain RecoveryRequired with provenance retained. No cross-backend compensation
removes successful protection while ENABLE remains desired.

The adapter, managed renderer, two journal payloads and local compensation stay
specialized. No third journal record or new universal transaction engine exists.
Unknown ownership and unresolved publication refuse mutation; they are not
adopted or silently cleared. Ordinary SSH policies consult the same current
unified obligation and retain SshMfaReference through apply/release. There is no
registry dependency on the not-yet-registered public policy.

Lock order for composite operations is identity configuration mutex, SSH resource
mutex, then the existing interprocess PAM provider domain. Nested PAM backend
calls retain the same domain; an in-process recursive guard also excludes other
threads. Both authoritative config generations are pinned until final proof.

Package uninstall is separate from administrative DISABLE: fixed internal SSH
and system MFA release nodes are independent of public policy status.
SSH detaches before system MFA, ordinary SSH owners and its PAM/SSSD inputs;
system MFA releases before shared providers. Port remains last among ordinary
SSH owners. UNINSTALLING, writer and physical-absence fences remain required;
policy selections are preserved. No legacy installation conversion is supported.

## Domain continuation в staged SSH

В поддерживаемом mixed route `pam_localuser.so` без аргументов выбирает
domain continuation после доказанного предыдущего SSH метода.
У локального продолжения сохраняются обязательный TOTP и принятый
faillock preauth. Доменные password/key маршруты сохраняют те же
OpenSSH protocol chains и штатную account verification.
[Local-only контракт и evidence](native-mfa-d13/local-only/README.md).
