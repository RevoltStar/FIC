# G2-B/G2-C stabilization

Base `4e8d77415603cf31e87f543989eac60b6c1d45e1`; code commits
`2d86d82af39cc320fe2b661e170e6de8f2d59f59` and
`da3369de2095648833095301bd0688691d98b1d7`. No push.
Research archive SHA256 `2fb7a8d74409da7e74ea951f4c7444b47b1bbb0783a49669d8c397e074e03595`.
G1 semantics and the accepted full privileged transaction/live common-auth architecture remain.
G2-D, remaining G2-E and G3 are not declared complete.

| Замечание аудита | Подтверждено/опровергнуто | Фактическая причина | Исправление | Production call site | Регрессионный тест | Результат |
|---|---|---|---|---|---|---|
| Старый stack / новый adapter | Подтверждено | Adapter игнорировал выключенный duplex flag | Явная transaction role; established gate OTP-only, без weak fallback | pam_fic_unlock_totp::pam_sm_authenticate | Level C legacy/new KDE/XFCE, 3 faillock strategies | PASS |
| LF framing | Подтверждено | Helper не дописывал delimiter | Одна bounded transport implementation | runUnlockBridgeClient/Server | 32 real socketpair process exchanges, partial reads/writes, EINTR, NUL/CR, EOF, timeout | PASS |
| Ранний ResultOk / child status | Подтверждено | Result до completion, waitpid status игнорировался | Один terminal result после mandatory completion; EOF и normal exit(0) | UnlockTotpHelper transaction callback; finishUnlockBridgeChild | 32 transport cases + 4 production completion compositions | PASS |
| KDE SingleInput | Подтверждено | single style не управлял conversation; prompt-text authority | Combined FULL / whole password PASSWORD; trusted stage selects OTP | runEnvelope/conversation; transactionalAuthenticate | Process modes; Level C; native KDE password ending 246810 | PASS |
| Mandatory service gates | Подтверждено | Private graph терял nologin/user!=root; outer gates выполнялись после trust | Mandatory gates внутри обоих private graphs; outer proxy + optional wallet | renderUnlockOuterEnvelope; runEnvelope | Renderer negative/semantic tests; stock vendor KDE Level C/D | PASS |
| Verifier / publication | Подтверждено | Text presence checks, renderer не вызывался backend | Exact bounded projection + existing symbolic FULL/PASSWORD proof; System publication/release | applySystemMfa; publishUnlockEnvelopes; verifyDebian13SystemMfa | Renderer ownership/CAS/drift/release; real PAM; native release/re-enable | PASS |
| FULL без graph proof | Подтверждено | Full mode ошибочно разрешал unknown graph | Отдельный authenticationGraphProven; transaction DENY при unknown closure | resolveUnlockBridgeMode; helper dispatcher | unlock_bridge_tests missing/mismatched graph | PASS |
| Receipt без binding | Подтверждено | Early return до receipt check | Mandatory receipt/context before optional trust | publishUnlockBridgeTrust | Unit missing receipt + unbound FULL; actual PAM without logind | PASS |
| FULL binding recheck | Подтверждено | Проверялась только freshness SID | Повтор direct/unique predicate, exact identity; provenance из того же resolution | recheckUnlockBridgeContext; resolveUnlockSessionBinding | New suitable SID, direct→fallback race, identity/context changes | PASS |
| OTP lane while typing | Подтверждено | Admission lock до input | Lock только после actual OTP input/registration proof | UnlockTotpHelper conversation | Real helper paused at OTP prompt + root flock observation/cancel | PASS |
| Optional DE | Подтверждено | Оба DE были обязательны в digest | Proven presence/absence + local/vendor closure | readMfaAuthGraphSnapshot; publication plan | None/one/both routes, DE removal, vendor absent/unsafe | PASS |
| Approved closure | Подтверждено | Digest подменял semantic proof; include dependencies не покрывались | Semantic producer proof; transitive closure + installed module metadata; runtime reread | publishAppliedActivationState; readMfaAuthGraphSnapshot | Graph/resource drift, renderer private mutations, context process tests | PASS |
| Publication + invalidation failure | Подтверждено | Две failed writes только логировались; apply сообщал success | Durable invalidation BEFORE NEW activation/release; explicit error after PAM effects | invalidateBeforeMutation; publishAppliedActivationState | Real EACCES capability-limited release: old applied readable, no PAM effects | PASS |
| Application receipt read | Дополнительно подтверждено | Linux-PAM pam_get_data application call returns PAM_SYSTEM_ERR | Helper-owned same-process PAM_CONV context, guarded modules | UnlockPamContext; pam_fic_unlock_stage; runEnvelope | Actual production PAM/helper transactions | PASS |
| Compensation witness loss | Дополнительно подтверждено | После private rollback failure откат продолжал удалять outer witness | Stop at first compensation failure; retained owner can release | PamUnlockEnvelopePublication::install | fsync failure on publication + compensation, normal recovery release | PASS |
| Lockout scope after publication | Дополнительно подтверждено | Scope verifier видел proxy вместо proven original graph | Общая verified projection в обычном и lockout verifier | projectVerifiedUnlockService; verifySystemMfaLockoutScope | Final Level C verify-unlock-lockout on required/requisite | PASS (existing account refusal preserved for stock XFCE without account stack) |
| Release without outer witness / durability | Дополнительно подтверждено | Отсутствие outer скрывало generated private state; already-pristine private files не имели recovery barrier | Missing/unmanaged outer требует exact pristine private proof; CAS durability barrier до witness removal | proveReleasedPrivate; publication install | Deleted/restored outer refusal, failed private fsync retains witness, durable retry/idempotency | PASS |

## Сохранено и заменено

Сохранены G1 secure storage/decision/session predicates, activation identity,
generation/revision/CAS, secure readers, tmpfiles, existing System/SSH backends
и два owners. Единственное добавление к G1 binding result — provenance bool:
caller больше не делает отдельный, потенциально противоречивый direct lookup.

Заменены conversation/transport и bounded renderer: локальные исправления старого
flow не устраняли несовместимость framing, nested Primary, ранний успех и утрату
gates. Старый OTP-only path восстановлен из ранее проверенного поведения.
Удалены obsolete PAM data-name constants; compatibility aliases не добавлялись.

## Authentication flow

Outer proxy → SUID helper → approved graph + actual native session/mode → fixed
private PAM handle → mandatory service gates + live common-auth → Primary/actual
OTP + aggregate success + final PAM_USER UID → pam_end → mandatory context/binding
completion → optional trust write → final result/EOF → normal helper exit → PAM_SUCCESS.
KDE FULL combined; XFCE FULL Primary→OTP; PASSWORD всегда весь пароль.

Решения исполнителя: explicit transaction role; same-process context вместо
запрещённого application pam_get_data; shared bounded transport; existing symbolic
interpreter вместо нового verifier engine; bounded reversible witness в existing
System owner; before-mutation invalidation; separate optional trust outcome.
KDE vendor override scope отдельно одобрен пользователем. Vendor не изменяется.

## Validation levels

* A/B: final targeted CTest 5/5 PASS; 32 actual production client/server exchanges
  и framing, 4 process compositions production completion с dependency fixtures.
  Fixtures не выдаются за actual PAM/native identity.
* C rc1: real Debian13 PAM/helper, 3 strategies (none/required/requisite), 48
  authentication verdicts + admission/missing-registration/release: 57 observations PASS.
  Непривязанный FULL не создавал trust. Wrong Primary tally=1, wrong OTP tally=0;
  XFCE wrong Primary не запрашивал OTP.
* D rc1: реальные production DEB `0.0.0~g2bc.1`, VerifiedProcessExecutor backend,
  native KDE X11 и XFCE X11: 17 scenarios каждый PASS, actual logind UID/SID.
  0/-1/positive Grace, wrong factors/recovery, non-extension, expiry,
  cache storage failure, idempotency, release/re-enable. Explicit cache deletion
  перед positive FULL моделировала потерю optional cache, не создавала trust.
  KDE подтвердил открытый PASSWORD dialog через deadline; XFCE после expiry
  показал FULL OTP prompt. Это не одинаковая UI lifecycle assertion.
* Final commit: Debian12/libsystemd252 actual build + 7/7 PASS, including private D-Bus.
  Ubuntu26.04 build + 6 PASS, incarnation SKIP (no dbus-daemon in image).
* Final rc3 Debian13 full incremental build PASS. Full CTest 258: 253 root PASS,
  4 SKIP, one DAC-dependent Journal fixture fails as root and PASS as nobody:
  combined 254 PASS / 4 SKIP. Git-dependent tests use local Git pointer without
  global Git env, preserving temporary Git test semantics.
* Final rc3 Level C: 59/59 observations PASS (48 real auth verdicts plus 11
  admission/registration/release/scope observations). Retry now follows wrong
  Primary without external faillock reset; existing account-only reset semantics
  preserve tally=1 until an account call. No account stack was invented for XFCE.
* Seven rc3 production DEB built; actual native .2→.3 upgrade PASS.
  KDE/XFCE final .3 smoke: 6/6 scenarios each PASS. Native real-EACCES
  invalidation fence PASS again. Override absent, vendor unchanged, XFCE bytes
  restored before package removal; validated result JSON stored in vm/final-results/.

## Evidence and environment caveats

`source-rc1.json` identifies pre-final dirty snapshot; rc2/rc3 manifests identify
exact git archives of the code commits. Rc3 reused compiler outputs only for
byte-identical inputs and preserved their source timestamps; new inputs rebuilt. Logs do not imply clean source before that commit.
The first Level C run exposed a harness expectation typo (verify=PRESENT, not verify=1).
The first KDE matrix exposed a harness error: changing Grace does not erase fresh G1 trust.
Both failures are preserved separately and corrected reruns passed.

Root CTest bypasses DAC-based Journal failure fixtures; repeat Journal as nobody.
Git-dependent static/evidence tests need history bundle absent from source archive.
Disposable container does not provide real host systemd for all native package tests;
SKIP remains explicit. Host DM root test is verified separately in root container.

Overnight VM recovery restored pre-install PAM, intentionally removing package
infrastructure. Cleanup repaired only neutral conffiles from the same DEB and
regenerated common PAM after ownership release; ordinary purge then passed.
Final removal exposed the concrete remaining refs: pam-auth-update's
`common-*.pam-old` backup files are included by PackagePamHooks inventory. Final
cleanup moved only backups proven unreferenced by every remaining PAM file to
a root-private directory, retaining bytes/metadata before retrying ordinary purge.
This inventory/backup interaction is an existing package-lifecycle limitation,
not a failure of System ownership release (97/97 groups were released).
Unrelated existing SSH inventory rejects stock absolute alternatives alias
`gdm-smartcard`; temporary relative alias preserved the same target inode for
ordinary removal. Full baseline restored its original alternatives link.
No SSH inventory weakening or lifecycle override was added.

Auto-review rejected recursive GUI evidence transfer. Exact result JSON files
were then schema-checked and scanned against the actual private password/seed
before copying. Screenshots and root-private baseline/credentials were not exported.

## Remaining bounds

No G2-D initial-login trust seed/GDM reauthentication, no whole G2/G3 readiness,
no new public MFA/Grace registration. No final suspend/resume acceptance, no new
Wayland/ALT native claim. Remaining G2-E/G3 enrollment, alternative-route and release
gates stay outside scope. Final native cleanup completed: ordinary purge proved 97/97 released resource
 groups, stopped writers and detached PAM. Original 77-file baseline matches,
 fixture account/credentials removed, GDM active, stock alias restored, recovery
 disarmed, lifecycle REMOVED retained by package contract. Fresh independent
 SSH TCP login and sudo PASS; `vm/final-baseline-restored.txt` and
 `vm/fresh-ssh-sudo.txt`. Original manual payload/TOTP data were preserved.

Code diff against base: 35 files, +2435/-646 lines (docs/evidence excluded).
Repository work is committed locally; no push. Debian12/Ubuntu common/G1 inputs
are byte-identical across rc2/rc3; the final change concerns System release only.

Logs are whitespace-normalized for repository review only. Exact original bytes
are preserved in adjacent `.raw.gz`; hashes and transformation are recorded in
`log-normalization.json`. Test verdicts/content are unchanged.
