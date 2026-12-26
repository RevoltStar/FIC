# SSH verified activation adapter v1

## Назначение и trusted reference

`fic/src/service/ssh/SshVerifiedActivationAdapter.h` — самостоятельный production
компонент, вызываемый Debian 12/13, Ubuntu 24.04/26.04 и ALT p11 SSH policy apply. Сам adapter не пишет
persistent конфигурацию, не получает ownership и не выполняет rollback/compensation.
`Ssh::apply()` и существующий `SshRollback` отвечают за provenance, CAS/save и journal finalization.

```cpp
using namespace fic::service;
using namespace fic::service::ssh;
SshVerifiedActivationRequest request;
request.reference.unit = "ssh.service";
request.reference.paths = callerAuthorizedFilesAndExactDirectoryManifests;
request.reference.timeout = std::chrono::seconds(10);
request.policies = {{"ssh_root_login", "no"}, {"ssh_pubkey_auth", "yes"},
                    {"ssh_use_pam", "yes"}, {"ssh_max_auth_tries", "3"},
                    {"ssh_port", "2222"}};
auto result = SshVerifiedActivationAdapter::activate(request);
```

Caller предоставляет **ожидаемые**, уже авторизованные SHA-256 и exact manifests.
Adapter сверяет наблюдаемые байты с ними; не вычисляет reference из текущего
файла для автоматического принятия его как желаемого. Считывание байтов для
сверки не является enrollment. В native harness reference формируется из
заранее заданной synthetic fixture — только test provisioning.

Trusted reference, observed state и FIC ownership различаются. `captureReference()`
читает root-controlled штатные источники через descriptors, проверяет supplied SHA
основного файла из CAS snapshot, exact manifests и metadata повторным capture.
Это operation-local reference чужих доверенных входов, а не enrollment их как
желаемых policy values или ownership. Желаемое значение приходит из policy config;
ownership доказывается отдельно managed blocks и `DaemonMutationJournal` **до**
построения reference. После save разрешается изменение только основного файла,
закреплённое installed-state receipt; все чужие inputs сохраняют прежние SHA/metadata.
Полный publication environment preflight выполняется read-only до Prepared/save.

Проверяются полный набор путей, canonical lowercase SHA, дубликаты/пересечения,
manifest, лимиты generic activator и identifiers/значения выбранных политик.
Неполный reference отклоняется целиком. Общие snapshot bounds и metadata
контракт остаются [прежними](verified-config-service-activator.md).

## Поддерживаемый launch profile

Build profiles **Debian 12/13, Ubuntu 24.04/26.04 и ALT p11**, подтверждённые `/etc/os-release`.
Ниже описан Debian service profile. Ubuntu использует отдельный закрытый
[socket profile](ubuntu-ssh-socket-activation-spec.md) того же engine, допускающий
inactive service при persistently enabled/active socket и проверяющий listener/FD.
ALT использует закрытый AltSshSimple profile в том же engine: stock simple/none,
sshd-owned listeners и local protocol readiness; [точный ALT contract](alt-p11-ssh-verified-activation.md).
Следующие Debian-specific paths/argv не переносятся на ALT. Active release использует
тот же platform engine; доказанный offline release не заявляет runtime activation.
Доверенные SSH paths явно передают внутренний `AllowKnownShared` на всех этапах:
captureReference preflight, activation и snapshot validation (включая offline release).
Известные shared/shared-slave parents поддерживаются без private boundaries;
unknown optional metadata остаётся unsupported. Public/generic API и SSSD сохраняют
строгий default. Подробный [propagation contract](verified-config-service-activator.md#propagation-строгий-default-и-доверенный-ssh-path).

Используются `SystemdActivation::preflight()` и существующий typed D-Bus
`readLaunchContract`, включая canonical identity, triggers, namespace/sandbox,
loaded values и unit-source fingerprints. В v1 дополнительно требуются:

* `ssh.service`, active/running, notify/main, без pending job и socket triggers;
* vendor FragmentPath `/lib/systemd/system/ssh.service` либо
  `/usr/lib/systemd/system/ssh.service`; ограниченные drop-ins описаны ниже;
* exact argv `ExecStart=/usr/sbin/sshd -D $SSHD_OPTS`, без execution flags;
* exact `ExecStartPre=/usr/sbin/sshd -t`, без flags;
* пустые ExecCondition/StartPost/Stop/StopPost, Environment/PassEnvironment/
  UnsetEnvironment;
* единственный typed EnvironmentFiles entry `[/etc/default/ssh, optional=true]`.
  Файл всё равно обязан существовать и иметь явный File reference;
* stock root credentials: пустые User/Group/SupplementaryGroups;
* root-controlled sshd, разрешённый `PlatformExecutableResolver`, с заранее
  доверенным hash в `CommandHashStore`. Adapter сам hash не enroll-ит.

Профиль строже произвольной Debian-конфигурации. Допустимы только drop-ins
`/etc/systemd/system/ssh.service.d/*.conf` с `[Unit] Description=` и
`[Service] CPUWeight=1..10000`. Их содержимое связано с unit-source fingerprints;
continuations, substitutions и неизвестные директивы отклоняются. Дополнительные
hooks/envfiles/options и override unit Unsupported. ExecReload не вызывается;
обычного reload/restart fallback нет.
Initial argv не извлекается из изменяемого process title `/proc/PID/cmdline`.

### Manager.Environment

SSH-specific pure classification допускает только следующие keys:
`LANG`, `LC_ALL`, `LC_CTYPE`, `LC_NUMERIC`, `LC_TIME`, `LC_COLLATE`,
`LC_MONETARY`, `LC_MESSAGES`, `LC_PAPER`, `LC_NAME`, `LC_ADDRESS`,
`LC_TELEPHONE`, `LC_MEASUREMENT`, `LC_IDENTIFICATION`, `PATH`, `XDG_DATA_DIRS`.
Пустой массив допустим. Требуются JSON array/string entries и `KEY=VALUE`
с разделением по первому `=`; дубли keys запрещены. Неизвестные keys —
UnsupportedConfiguration. Диагностика различает malformed syntax, unknown key,
unsupported value и duplicate; values не печатаются. Автоматические process
variables (INVOCATION_ID, USER, LISTEN_FDS и т.п.) не являются автоматически
разрешёнными assignments в глобальном manager block.

Locale: до128 ASCII bytes, special `C`, `POSIX`, `C.UTF-8`, `C.utf8` либо
`language[_territory][.codeset][@modifier]`. Language — 2..8 letters,
territory — 2..8 letters/digits, codeset/modifier — 1..32 letters/digits/`_`/`-`
с первым letter/digit. Запрещены path separators, controls/whitespace,
composite LC_ALL, shell syntax и другие формы вне этой малой грамматики.
Например ru_RU.UTF-8, en_US.UTF-8, de_DE.UTF-8, fr_FR.UTF-8, ru_RU.utf8
принимаются. Наличие locale на ОС не проверяется: это supported name grammar,
не availability или ownership proof. LOCPATH/GCONV_PATH не разрешены.

PATH — только четыре exact значения:

```
/usr/sbin:/usr/bin:/sbin:/bin
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/snap/bin
```

Первые три сохранены; последний измерен на Ubuntu26.04. Arbitrary absolute,
relative/user paths, перестановки, empty components не разрешены. Stock
ExecStart/Pre и server re-exec используют абсолютные пути. Сохраняется trust
OS/loader/libraries; безопасность произвольных post-auth programs не доказана.
Применение общей классификации на пяти profiles не означает наличия Snap
или Flatpak на каждом: они не становятся executable/input dependencies.

XDG_DATA_DIRS: до512 bytes, 1..4 components, разделённых `:`. Конечный набор:
`/usr/local/share`, `/usr/share`, `/var/lib/flatpak/exports/share`,
`/var/lib/snapd/desktop`. Допустим один trailing `/`; порядок произвольный,
но сохраняется. Relative paths, empty components, повторные slash separators,
dot traversal и duplicate dirs после снятия trailing slash запрещены.
Отсутствие variable и отсутствие optional export dirs допустимы. Существование,
recursive ownership и содержимое этих dirs не проверяются и не входят в SSH
closure: их потребление stock server launch не установлено.

Назначение Snap directory подтверждено установленным Ubuntu26.04 snapd
2.74.1+ubuntu26.04.4 (`dpkg-query -S /etc/profile.d/apps-bin-path.sh`): profile
добавляет `/var/lib/snapd/desktop` в XDG_DATA_DIRS для desktop data exports.
См. также [upstream описание desktop exports](https://forum.snapcraft.io/t/apps-gui-icon-desktop/12187)
и [XDG basedir specification](https://specifications.freedesktop.org/basedir/latest/).

Default-deny сохраняет отказ для LD_*, LOCPATH, GCONV_PATH, GLIBC_TUNABLES,
SSHD_OPTS, OPENSSL_* overrides, LANGUAGE, неизвестных LC_/XDG_* и любых других
keys вне списка. Это allowlist, а не blacklist с разрешением остальных keys.

**Классификация не преобразует исходный launch contract.** Весь sorted D-Bus
Manager.Environment, включая исходные locale/XDG bytes и порядок XDG paths,
по-прежнему сравнивается между admission, publication и activation, а затем
при runtime confirmation. Supported→supported change также interference.
Generic engine/D-Bus reader и C-localized окружение команд FIC не менялись.
Read-check-start не становится атомарным против privileged change/revert;
existing trusted-OS и residual ABA assumptions сохранены.

### EnvironmentFile

Поддерживается ровно один assignment `SSHD_OPTS=` с необязательными leading и
trailing spaces/tabs, пустые строки и полнострочные `#` comments. До 64 KiB.
Пустые `SSHD_OPTS=""` и `SSHD_OPTS=''` также разрешены. Никаких других
assignments, duplicate assignments, непустого quoting, continuation, CR,
NUL или дополнительных аргументов.
Это сознательный classifier небольшого языка, не копия systemd env parser.
`-f`, `-o`, `-p` и неизвестные opts отклоняются **до restart**.

## Include closure и отрицательное множество

`SshVerifiedInputClosure` использует `parseSshConfigLine` только внутри строгого
ASCII subset. Корень — `/etc/ssh/sshd_config`. Разрешены:

* literal normalized Include внутри `/etc/ssh/sshd_config.d/`, без symlink, traversal, quoting/escapes;
* relative Include разрешается относительно `/etc/ssh` и обязан остаться внутри `.d`;
* только glob `*.conf` внутри поддерживаемой `.d` области, с wildcard лишь в basename;
* вложенные/несколько/повторные Include в исходном порядке, до глубины 16,
  256 file visits, 65536 lines и 8192 bytes/line;
* пустой glob, если его **корень каталога** является явным Directory target с
  exact manifest; отсутствующий literal — только с таким защищённым parent.

Glob не выполняется по изменяемому дереву. Кандидаты выбираются из уже
проверенных bytes/manifests в ASCII lexical order; dotfiles исключаются, как у
проверенного OpenSSH/glob без GLOB_PERIOD. Защищается целый каталог, включая
negative set, а не только текущие matches. При original-FD добавлении нового
файла в исходный каталог опубликованный RO directory не меняется; после cleanup
P выявляет появившийся файл. Защита отдельными File targets вместо Directory
не допускается для glob даже при пустом результате.

Caller не может расширить Include boundary дополнительными trusted directories.
Путь проверяется до expansion, даже при пустом glob или Include внутри Match. Missing Include без
выразимой защиты namespace, directory-glob, `?`, произвольные wildcard patterns,
`~`, `%`, не-ASCII paths, неоднозначный syntax и рекурсия отклоняются.
Placeholder-файлы и автоматические исправления отсутствуют.

Whitelist остальных директив v1: PermitRootLogin, PubkeyAuthentication, UsePAM,
MaxAuthTries, Port, ListenAddress, AddressFamily, HostKey, PidFile, LogLevel,
VersionAddendum, PermitTTY, PasswordAuthentication, KbdInteractiveAuthentication,
PrintMotd, X11Forwarding, AcceptEnv, Subsystem, AuthorizedKeysFile, UseDNS,
PermitEmptyPasswords, StrictModes, LoginGraceTime. Native sshd дополнительно
проверяет их значения/арность. Неизвестные directives отклоняются.
Общий `SshPolicySemantics` используется runtime audit и closure classifier:
глобальное выбранное значение проверяется точно; условный MaxAuthTries должен
быть положительным и не больше эталона; PermitRootLogin допускает только равный
или более строгий режим (no < forced-commands-only < prohibit-password, включая
without-password); PubkeyAuthentication=yes допускает только yes. Port и UsePAM
в Match не допускаются. Само значение/контекст дополнительно подтверждает native
sshd -t/-T; таблица не заменяет OpenSSH parser.

Поддерживаются только Match all отдельно либо пары User/Group/Address/
LocalAddress/LocalPort/Host + pattern; проверяются все criteria, не только первое.
Unknown/exec/malformed criteria fail-closed. Include наследует текущий Match
контекст, но изменения Match внутри child-файла не выходят в caller или соседний
файл glob: это подтверждено native OpenSSH. Trusted paths, exact manifests,
negative sets, recursion/line/byte bounds не расширяются. Это не попытка доказать
все Match contexts перебором нескольких -T -C probes: каждая выбранная условная
директива независимо ограничена общим порядком строгости.

Каждый explicit HostKey и companion `.pub` должен иметь reference coverage.
При отсутствии HostKey поддержан полный штатный Debian default set: RSA, ECDSA
и ed25519 по `/etc/ssh/ssh_host_{rsa,ecdsa,ed25519}_key`, вместе с `.pub`.
Отсутствие любого reference этого набора отклоняется; metadata private keys не
ослаблены. Набор подтверждён реальным sshd -T на Debian12/13. HostKeyAgent, HostCertificate и
прочие неописанные launch/config dependencies v1 не принимает. Secret bytes
не включаются в diagnostics/evidence. Private HostKey должен быть regular, UID 0,
с mode ровно 0600 или 0400; group/other, special bits, symlink, xattr/ACL
не допускаются. Это отдельное preflight-ограничение, даже при совпадении SHA.
Companion `.pub` не считается private key; 0644 разрешён.

## Selected policy proof

Классификация переиспользует `sshPolicyDirectiveSemantics()` и
`sshPolicyDirectiveKeyword()`. Значения соответствуют существующим FIC policy types:

| Identifier | Reference | Проверка |
|---|---|---|
| ssh_root_login | no / prohibit-password / forced-commands-only | Scalar first-wins |
| ssh_pubkey_auth | yes | Scalar first-wins |
| ssh_use_pam | yes | Scalar first-wins |
| ssh_max_auth_tries | 1–5 | Scalar first-wins |
| ssh_port | 1–65535 | Единственный ожидаемый effective port; ListenAddress не задаёт другой порт |

Numeric reference — canonical decimal без leading zero. Нужна непустая selection;
неизвестная политика или будущая политика без явного v1 contract — Unsupported.
Adapter не применяет политику, даже если она NonCompliant.

Используется `SshRuntime::policyValueCompliance()`, который вызывает тот же
`verifyLoadedConfiguration`, что `verifyPolicyValue()`, сохраняя Unknown отдельно
от NonCompliant. Проверка syntax/effective state — настоящий trusted `sshd -T`
с default config path, clear environment, C locale, bounded output/deadline;
никакого invented `-f` или CLI override. `SshConfigAudit`/trustedSshInput
переиспользуются через runtime и capture. `sourceIdentity()` изучен, но не
используется как closure proof: он не защищает negative glob set. Adapter
передаёт более полный reference/identity/manifest contract generic engine.

`sshd -T` **не единственное runtime доказательство**. Семантика сначала проверяется
read-only в preflight, затем повторяется на опубликованном защищённом snapshot
до restart. READY и идентичность нового процесса подтверждает generic engine;
ready callback сверяет `/proc/newMainPID/exe` с закреплённым доверенным sshd,
а также повторно проверяет executable hash/path identity. В native gate отдельный
loopback probe читает реальный banner/KEXINIT, а `ss -lntp` связывает конкретный
socket `127.0.0.1:2222` с **новым MainPID в той же строке**.

`C=Proven` означает ровно значения из request.policies при указанной грамматике,
launch и trusted-platform модели. Это не проверка всего OpenSSH, способов
аутентификации, ключей пользователей, PAM stack или всех контекстов подключения.

## Внутреннее расширение engine и TOCTOU

Публичный generic API с одними paths/digests не связывает внешний preflight
с launch contract и не позволяет доказать семантику внутри уже опубликованного
snapshot. Поэтому по согласованию добавлен **внутренний**
`VerifiedConfigActivationProof.h` / `activateWithProof()`:

1. Expected configuration сравнивается с новым generic preflight до mount.
2. Source root identities/mount IDs и полные tree attributes сравниваются с
   захваченными adapter expectations при generic capture до первого mount.
3. `published` callback проверяет closure/env и semantics после публикации RO,
   до restart. После callback engine повторяет проверку snapshot/observer.
4. `ready` callback проверяет executable нового READY MainPID; после него
   engine снова подтверждает snapshot, readiness и process identity.
5. Исключения callback используют тот же failure/cleanup путь. Callbacks не
   заменяют snapshot, restart, observer или cleanup.

Публичный `VerifiedConfigServiceActivator::activate()` остался без изменений;
оба entrypoint используют **один perform engine**. Adapter вызывает согласованный
internal entrypoint, а не буквально публичную функцию. Test hooks существуют
только при FIC_ACTIVATOR_TESTING и не предоставляют production bypass.

Исходные inode/metadata, exact manifests, env и launch contract привязаны к
одному request. Замена inode с тем же SHA, source mode drift, новый glob match
или изменение directory identity между preflight и engine дают отказ до restart.
Original-FD writes после публикации не меняют прочитанный snapshot и отражаются
отдельно в P. Общий timeout охватывает preflight, generic activation и P;
по истечении deadline общий Success не возвращается, runtime outcome сохраняется.

Это всё ещё последовательные проверки, не атомарный filesystem transaction.
Сохраняются документированные ограничения privileged/coarse-clock ABA, доверия
к kernel/filesystem/LSM и отсутствия постоянного наблюдения после return.

## Раздельные результаты A / B / C / P

| Поле | Смысл |
|---|---|
| inputs (A) | Proven только после подтверждённой защищённой активации |
| activation (B) | Исходный ActivationResult целиком, без изменения status/primaryStatus/READY/cleanup/residuals |
| semantics (C) | Proven / NonCompliant / NotProven / Unsupported для selection caller |
| persistent (P) | Проверенные после cleanup reference bytes/manifests и стабильные identity/metadata относительно operation baseline, отдельно от runtime |
| activationAttempted | Вызван generic engine; **не** утверждение, что restart уже запрошен |
| status | Success / Refused / ActivationFailed / RuntimeActivatedButPersistentDrift |

Общий Success требует успешного B/cleanup и A=C=P=Proven. При A/C Proven,
B Success и P NonCompliant возвращается RuntimeActivatedButPersistentDrift,
без попытки переписать диск, откатить или повторно reload-ить службу.
После CleanupFailed A/C могут остаться Proven, B сохраняет primaryStatus=Success,
но общий Success запрещён; P при недоступном исходном состоянии — NotProven.
Невозможность проверить P не превращается в доказанный mismatch.
После отказа до engine `activationAttempted=false`; B default не является
заявлением о фактической неудачной активации. Общий статус и flag обязательны
для интерпретации результата.

P — моментная проверка после cleanup, не постоянная compliance/ownership.
После её завершения администратор может снова изменить файлы или службу.

## Persistent metadata proof

Authorized caller reference (SHA/exact manifests) и operation baseline имеют разные
роли. Первый задаёт разрешённые bytes; immutable начальный `Capture` фиксирует
identity/metadata только на время операции и не становится эталоном или ownership.
После возврата generic engine и cleanup выполняется один bounded capture оригиналов:
FD-based `readTree` связывает bytes со stat до/после чтения и повторной проверкой
xattr; SHA/manifests проверяются именно для этих bytes. Root descriptor identity
сопоставляется с tree stat и повторно открытым видимым root. Наличие mount на
controlled target/внутри Directory запрещает принимать snapshot за original.

Сравниваются точные root/relative-path keys и состав maps; root mount ID, device,
inode, mode/type, UID/GID; для всех tree entries — device/inode, type и все mode bits,
UID/GID, nlink, size, mtime/ctime (секунды и наносекунды). Atime исключён, поскольку
само чтение меняет его. Existing no-xattr/ACL и trusted-parent проверки сохраняются.
Даже ужесточение mode, смена GID при root UID или новый inode с прежним SHA — drift.
При успешно наблюдаемом несовпадении P=NonCompliant. Ошибка чтения, unsupported
metadata/mount или deadline дают P=NotProven. В обоих случаях общий Success запрещён,
а B сохраняется полностью; при подтверждённом drift и успешном B результат —
RuntimeActivatedButPersistentDrift. Дополнительных restart/cleanup/rollback нет.

Это последовательное моментное доказательство, не атомарная транзакция с чужими
writers и не постоянный мониторинг. Остаётся гонка после последней проверки;
скрытый privileged ABA, включая изменение/восстановление внутри неразличимого
разрешения ctime, не исключается. Совпадение SHA не компенсирует наблюдаемое
изменение identity или metadata. READY не обещает успешные последующие connections:
OpenSSH может перечитывать persistent inputs после снятия snapshot.

## Security review: границы доказательства

* Наблюдаемые foreign inputs становятся bounded reference только после trust,
  ownership и snapshot checks caller; это не желаемые policy values или ownership.
  Adapter не делает enrollment/managed block/compensation writes.
* CLI config path/options, скрытые env assignments, новые envfiles/drop-ins и
  изменённый loaded launch contract не дают verified-policy Success.
* Include graph и negative namespaces защищены exact directory snapshot; symlinks,
  неподдерживаемые пути и mount changes дают отказ, а не обход closure.
* Conditional assignments выбранных директив допускаются только по общему порядку строгости; Include boundaries проверяются независимо от Match. Unknown/NonCompliant не повышаются до Proven.
* `-T` повторяется на RO inputs до restart; runtime proof дополнен новым READY
  процессом с ожидаемым executable. Ошибки не скрывают B или cleanup failure.
* После READY оригинал может измениться через старый FD. Runtime факт сохраняется,
  P отдельно выявляет mismatch. Автоматического rollback/reload нет.
* Доверие к установленному OS/executable/dynamic loader/libraries остаётся
  исходной предпосылкой FIC. Нет аттестации libc/libcrypto/ld.so.preload или
  противодействия произвольной скрытой подмене всей ОС привилегированным actor.
* PAM configs, account/group databases, AuthorizedKeysFile/commands, DNS,
  moduli/KEX, session helpers и последующее чтение вне snapshot влияют на login
  после READY. Это **не входит** в C выбранных configuration values и не
  доказывает успешную/безопасную аутентификацию. Неподдерживаемые до-READY
  configuration directives/dependencies v1 не пропускает.
* Private HostKey bytes не логируются и не экспортируются. Native references,
  backups и ключи живут только внутри одноразового контейнера; экспортируются
  sanitized results.

## Validation

Результаты текущего запуска и точные ограничения:
[SSH native follow-up](verified-config-openssh-native-validation.md#ssh-adapter-v1-follow-up).
Набор unit проверяет reference, closure/limits, env/profile и malformed requests;
real Debian gate проверяет фактический adapter/sshd, а не mock restart.

## Debian policy lifecycle

1. Один process-local `sshResourceMutex` сериализует apply и всю rollback/disable
   decision; отдельного SSH flock нет. REFRESH использует schema 3 существующего
   MutationJournal (reader продолжает принимать schema 2).
2. Ubuntu 24.04/26.04 использует verified socket profile без legacy fallback.
   ALT p11 использует verified service profile; общий mutex и
   shared-file Prepared gate также защищают его SSH resource.
3. Admission требует persistent `enabled` и доказанный ready runtime. Disabled,
   masked, static, enabled-runtime, failed и inactive без Job дают отказ до записи.
   Activating/auto-restart, deactivating/reloading и inactive с pending Job могут
   ожидаться только до deadline. FIC не enable/start/unmask/reset-failed SSH.
4. Перед первым restart процесс консервативно выжидает прежнее неизвестное окно
   systemd StartLimitIntervalUSec; затем учитывает свои попытки в rolling budget
   StartLimitBurst. Ожидание происходит до записи и повторяется перед активацией.
   Поддержан interval 0 (лимит отключён) либо <=30s и burst 1..1024; большие/неясные
   лимиты Unsupported. Production admission/reference имеют 60s budget.
   Unit и лимиты не меняются. Чужие privileged restart вне контрольных точек
   не сериализуются этим локальным ledger.
5. Любой Prepared для того же main SSH resource блокирует apply и disable другой
   SSH-политики. Нет автоматического восстановления Prepared. REFRESH использует
   типизированный переход предыдущего и целевого ownership, описанный ниже;
   промежуточного освобождения прежнего ограничения нет.
6. Успешный apply включённой SSH-политики требует собственного policy sub-block
   и доказанного Applied journal ownership даже при compliant foreign configuration
   или совпадающем OpenSSH default. Первый apply проходит обычные Prepared, CAS и
   verified activation. Только owned-compliant reapply может переиспользовать
   действительный receipt без записи/journal mutation/restart. Durable save проходит
   через существующий CAS; затем adapter доказывает A/B/C, cleanup и P, а caller
   повторно сверяет installed main identity перед journal commit.
7. Ошибка после installed/unknown write не восстанавливает historical bytes:
   provenance остаётся Prepared либо journal становится недоступен до доказанного
   recovery при неопределённой durability journal. Ответ apply — failure с
   отдельным указанием saved/runtime/provenance. Даже успешный restart не скрывает
   CleanupFailed, persistent drift или journal commit failure.
8. Единственный bounded in-memory receipt связан с boot, canonical unit, полным
   launch, PID/InvocationID/executable identity+digest, input manifests/metadata и
   доказанными policy values. Повторный apply сверяет receipt, trusted executable,
   текущее process exe, inputs и admission; при совпадении restart не нужен.
   Другие включённые значения из доверенного NET.conf могут войти в receipt
   только после независимой проверки на том же опубликованном RO snapshot.
   Несоответствие или Unsupported дополнительной политики не влияет на выбранную.
   Изменение inputs/runtime/launch инвалидирует reuse. Receipt не переживает
   restart демона и не заменяет journal/ownership.

Это моментные доказательства с повторными проверками, а не непрерывный enforcement
или атомарная защита от произвольного privileged ABA. Readiness означает READY
ожидаемого процесса на проверенном snapshot; PAM login и будущие соединения после
cleanup требуют собственных гарантий. SSH больше не требует private mount boundaries на shared-root хосте.
Config/runtime A/C/P и listener proofs относятся к проверенной целевой службе.
Cleanup proof локален: downstream nested mounts могут сохранить propagated RO
copies после локального `Success`; другие consumers не аттестованы. Обнаруженная
локальная ошибка cleanup по-прежнему исключает общий успех.

Финальный native gate Debian12/13: на каждом по 30 generic experiments,
59 adapter cases и 24 module case groups. Реальные five-policy apply/listener,
repeated no-op, post-save/journal faults, launch refusal и late runtime proof
отказы проверены через systemd PID1/sshd. Pending restart управляется test-only
ptrace barrier с наблюдением настоящего deactivating state: success, failure,
deadline. Виртуальный admission state matrix проверяет остальные переходы.
Повторяемые команды и версии: [validation](ssh-debian-verified-policy-validation.md).
Старый linked native report описывает самостоятельный adapter.

Последующая Ubuntu socket activation реализована: [платформенный контракт](ubuntu-ssh-socket-activation-spec.md).
Результаты исходного Debian completion выше — исторический отдельный gate.

## Ubuntu socket policy lifecycle

Общий `Ssh::apply()` сохраняет journal/Prepared gate, CAS/durability и post-save
no-compensation contract. `prepareRuntimeProbe()` после ownership/reference/admission
проверяет/создаёт только отсутствующий stock `/run/sshd` и проверяет native endpoint
boundary до записи. Это единственная дополнительная ephemeral подготовка, без
service start и изменения administrative enablement.

Внутренний `ActivationProfile::UbuntuSshSocket` и фиксированный activation callback
доступны только canonical ssh.service на Ubuntu; публичный generic `activate()`
по-прежнему требует active notify service без socket triggers. Ubuntu callback
выполняется под тем же RO snapshot. Port changes требуют native daemon-reload и
restart существующего active socket с kernel/FD proof; остальные изменения —
refresh service либо normal local socket trigger. Snapshot/cleanup engine общий.

Active Ubuntu rollback использует тот же verified socket/generator/listener-FD
engine. Offline service+socket допускают ownership release, с проверками до/после
CAS и явным `ReleasedOffline; runtime NOT activated`. Disable ACK описан ниже.
См. authoritative [матрицу, proof, ограничения и эксплуатационные эффекты](ubuntu-ssh-socket-activation-spec.md).

## Crash-consistent ownership REFRESH

Изменение уже принадлежащего FIC значения — один переход в существующей записи
SSH, без промежуточного rollback. Planner сохраняет сторонние строки и прежние
wrapper IDs; конечные байты публикуются одной conditional atomic replacement.

Schema 3 хранит версионированные previous/target projections и последовательность
операции. Фазы: `prepared`, `published`, `durable_published`, `runtime_verified`,
`completed`. До durable finalization `applied_value` и текущее разрешение ownership
остаются прежними; целевая проекция становится текущей только в одной финальной
записи journal. Факты публикации включают inode/device/metadata/SHA и durability,
факты активации — input/semantic/persistent proof, readiness и identity службы.
Сам факт сохранения или READY не разрешает finalization при cleanup failure.

После возможного OS effect ошибка оставляет Prepared с previous/target и известными
фактами. Она блокирует apply и release всего общего SSH-файла, включая после
перезапуска. Автоматического recovery нет. Только доказанный no-effect текущей
попытки позволяет снять её intent, сохранив прежнюю Applied-запись. Indeterminate
journal запрещает новые операции до успешного reload; reload не завершает Prepared.

Новые wrappers при создании получают SHA-256 исходной строки (`ownership_version=1`).
Изменение тела при сохранённом ID отклоняется apply/release. Reader schema 2 сохраняет
ID-only provenance (`ownership_version=0`) без переписывания и без вычисления
исторического proof из текущих байтов. Legacy wrappers блокируют REFRESH; legacy
политика без wrappers может перейти на новый контракт при REFRESH своего доказанного
блока. Compliant same-value apply не отказывает только из-за legacy формата.

Ограничение legacy release намеренно сохранено: старый ID/structure proof не может
обнаружить корректно перекодированное чужое тело wrapper с прежним ID; такой rollback
восстановит текущее тело, а не доказанную историческую строку. Это ограничение старого
разрешения, не гарантия fingerprint-based ownership. Автоматической миграции,
adoption или восстановления исчезнувших артефактов нет.

## Verified configuration release

`SshActivationIntent::SelectedPolicies` сохраняет строгий непустой набор выбранных
ограничений обычного apply. `ConfigurationRelease` разрешает пустой набор, но
проверяет все оставшиеся ENABLE SSH policies. Их значения и статусы берутся из
свежего доверенного NET.conf и полного текущего registry; cached generation должна
совпадать с файлом. Disabled policy больше не является требованием. Поэтому release
root-login может законно открыть стороннее `PermitRootLogin yes`. Повреждённые или
неприменённые оставшиеся требования отклоняются до CAS.

План строится существующим ownership parser/release planner из текущего файла и
исторических permissions; пропавшие элементы не восстанавливаются. До CAS закрытый
validation-only entrypoint **того же** generic engine публикует RO snapshot текущих
Include/HostKey/environment inputs, а проверенный sshd читает planned main через
`-t/-T -f /dev/stdin`. Main заменяется в bounded closure analysis только в памяти.
Произвольные -f/launch options и внешние Include не добавлены. Это single-file
preflight для прежнего пути; multi-file Port использует отдельный bounded plan
и native proof всего опубликованного графа, описанные ниже. Snapshot validation
не является readiness/activation proof.

Для single-file release под process-local SSH mutex сохраняется schema3 release transition version2:
`previous` permission, null `target`, исходный/целевой digest, факт необходимости
replacement, predecessor status/error. Затем одна conditional replacement,
durability и exact installed-state receipt, verified platform activation, cleanup,
persistent proof и физическое отсутствие освобождённых artifacts. После publication
failure нет legacy reload или компенсации старым whole-file снимком. Неопределённая
операция остаётся Prepared и блокирует весь общий SSH resource, включая reboot.

Active Debian использует notify/process identity proof; Ubuntu — существующий
socket/generator/kernel/PID1+sshd FD proof (socket restart только при смене endpoints);
ALT — существующий simple-service invocation/executable/listener/banner proof.
Результат `RuntimeVerified` отличается от `ReleasedOffline`: последний допускается
только для доказанного inactive/dead, MainPID0, отсутствующего job (также остановленного
socket на Ubuntu), не запускает/не включает SSH и не заявляет readiness. Failed,
переходное или неподтверждённое состояние отказывается. Для native verifier на
Debian/Ubuntu переиспользуется проверенная штатная подготовка `/run/sshd`; это не
persistent ownership и не service start.

Остановленный systemd unit может быть GC-unloaded. Закрытые fixed-unit `RefUnit`
через доверенный system API bus удерживают только его загрузку на срок proof, без
jobs/start/enable; manager unique owner и root PID1 credentials перепроверяются.
Все authoritative launch checks сохраняют прежний root-PID1 private D-Bus peer.
Unit references не заменяют ни launch, ни process proof, и снимаются закрытием bus.

### Disable acknowledgement и uninstall

После verified release record остаётся Prepared в явно известной фазе
`released_awaiting_disable`. Только эта фаза без ошибки допускает повтор того же
явного disable: exact опубликованный main должен сохраниться, ownership artifacts
не должны появиться снова, остальные selections/runtime перепроверяются. Это
**не recovery неопределённого Prepared**. Любая ошибка перепроверки сохраняет intent
как unresolved transition, без автоматического повторного promotion.

PolicyDisableFlow сохраняет DISABLE; daemon заново строит registry, выполняет
release reproof и подтверждает durable explicit DISABLE/physical absence перед
единственным typed journal commit (RolledBack). При ошибке save/reload/final commit
сообщается, что physical release состоялся, а finalization не доказана; ENABLE не
объявляется успешно отключённым. Если save успел опубликовать DISABLE, это также не
выдаётся за атомарный откат. Старый Policy object не может заново создать блок:
verified apply требует актуальный trusted ENABLE configuration generation.

Daemon-owned UNINSTALLING использует тот же backend с пустым uninstall target,
не меняя сохранённые ENABLE/value. Terminal release commit выполняется только после
тех же proofs. Package lifecycle, admission и MutationJournal ownership engine не
заменены. Ошибка required release запрещает обычное удаление. ID-only legacy wrappers
сохраняют описанную выше ограниченную ID/structure permission; исторические body
fingerprints из текущих байтов не достраиваются.

Native evidence этого этапа отделяет backend fixture, реальные SSH/IPC/packages и
предыдущую REFRESH matrix; PASS одного слоя не служит доказательством другого.

Итоговая воспроизводимая матрица release и package/SSH administration:
[санитизированные результаты](../tests/integration/verified_config_service/openssh_native/evidence/release-lifecycle.json),
[команды и границы test environment](../tests/integration/verified_config_service/openssh_native/README.md#verified-release-and-real-packagessh-administration).
Пять userlands используют общий Docker/WSL kernel. Private mount boundaries в исторических fixtures не означали их автоматической
подготовки. I2 добавляет отдельные production SSH shared-root/run gates; исторические
результаты не являются результатами новой реализации.
Сохранение существующего loopback SSH connection на stock units измерено отдельно
от listener proof и не гарантируется для произвольной сети/custom KillMode.

### Ownership при initially compliant apply

Scalar sub-block помещается в начало main; чужие строки остаются неизменными,
глобальное значение всегда точно равно FIC. Для `ssh_port` все глобальные Port
в main, включая совпадающие, оборачиваются существующими FIC_DISABLED с новыми
IDs и сохранёнными body fingerprints. Existing wrappers не переворачиваются и
не получают новые IDs при reapply/REFRESH. Rollback удаляет только собственный
блок и разворачивает доказанные wrappers. Orphan markers, исчезнувший блок при
активном owner и неподтверждённый provenance запрещают apply; это не recovery.

`ssh_port` подавляет также все активные глобальные Port в реально подключённом
разрешённом Include-графе, включая совпадающие значения. Неиспользуемые файлы
не редактируются. Те же платформенные пути, bounded literal/`*.conf` grammar,
рекурсия/лимиты, negative sets, trust/mount/alias checks остаются обязательными.
Сторонние ListenAddress не подавляются. Дубли endpoints не нормализуются.
Scalar-политики не используют многофайловый writer.
Ubuntu использует прежний socket/listener/FD proof; при совпадающем endpoint
публикация owned-блока не требует лишней регенерации socket. ALT сохраняет
Type=simple и существующий readiness proof. Enable не создаёт SSH ownership.

OpenSSH defaults учитываются только в допустимых значениях FIC: native
MaxAuthTries=6 вне диапазона политики1–5, UsePAM=no не допускается fixed=yes
политикой. Такие запросы отвергаются; validators не расширяются.

EOF framing является foreign state: SSH serializer сохраняет наличие/отсутствие
конечного LF из текущего CAS snapshot. Поэтому initially compliant файл без LF
также получает ownership и возвращается byte-exact после release. Snapshot-copy
используется для planned hashes и native validation, та же сериализация — для
условного writer. Ни EOF, ни исторические foreign bytes не добавляются в journal;
последующее внешнее изменение EOF сохраняется из текущего snapshot. Остальные
FileHandler subclasses используют прежний default serializer.

Исторический initially-compliant gate коммита e7acd8b: [ownership evidence](../tests/integration/verified_config_service/openssh_native/evidence/ownership-lifecycle.json).
Все пять платформ: 9 сценариев / 43 операции; installed CLI/IPC gate — Debian12.
Полный Debian12 build успешен; полный CTest содержит отдельный отказ устаревшего
SSSD source-bound evidence и четыре opt-in SKIP, перечисленные в отчёте.

### Многофайловое Port ownership

Источник позиций — существующий bounded classifier `SshVerifiedInputClosure`.
Он сохраняет логические Include visits и физические глобальные позиции Port;
повторно подключённый файл планируется один раз. Контекст Match наследуется
при входе и восстанавливается при выходе из Include, как в
[OpenSSH servconf.c](https://github.com/openssh/openssh-portable/blob/V_9_2_P1/servconf.c).
Port в условном контексте отвергается. Для подавляемых Port поддержан bounded
числовой синтаксис 1–65535 (включая leading `+`/нули в пределах исходного line bound);
service-name aliases не интерпретируются FIC, поскольку требуют незащищённого
NSS/services input. Их не пытаются разрешать собственным вторым parser.

SSH payload сохраняет прежние main `disabled_mutation_ids`/`wrapper_fingerprints`.
Добавлено `included_wrappers: {version: 1, files: {canonical_path: {id: sha256}}}`.
Это creation-time право удалить конкретный wrapper в конкретном файле, а не
backup всего файла. Старые schema2/3 payload и transitions v1/v2 читаются с прежним
смыслом: старые fingerprinted wrappers относятся к main, ID-only wrappers не
получают выдуманных fingerprints. Наличие новых данных не мигрирует старые записи.
Global MutationJournal schema остаётся 3.

Общий SSH transition v3 содержит previous/target ownership, sequence, полный
per-file before identity/metadata/digest, target digest, replacement/attempted и
publication receipt с отдельным durable. У initial операции previous ownership
явно отсутствует. Record ID + sequence задают одну логическую операцию.
До первого CAS весь план durable. Перед каждым CAS проверяются конфигурационный
intent, полный source generation/negative sets и уже опубликованные exact states;
attempt checkpoint precedes writer. Используются прежние AtomicFileWriter CAS,
metadata preservation и остаточная гонка against non-cooperating writers.

Изменяемые файлы публикуются независимо, без физической multi-file atomicity.
FIC не активирует промежуточный граф. После любого возможного эффекта или ошибки
checkpoint/cleanup/runtime/journal commit Prepared сохраняется и блокирует все
SSH apply/rollback. Blind compensation и автоматического semantic recovery нет.
Только в текущей попытке допускается no-effect abort: все предпринятые replacements
должны иметь прямой NotInstalled outcome writer, либо ещё не быть вызванными;
неизменяемые inputs лишь fsync-ятся. Fresh intent тогда удаляется через typed API,
REFRESH сохраняет предыдущий Applied owner. Unknown outcome, первая состоявшаяся
публикация, runtime effect и journal uncertainty запрещают такой abort. Эти факты
не реконструируются после restart; Prepared gate остаётся обязательным.
Внешний privileged запуск sshd между CAS не исключается блокировкой FIC.

Preflight проверяет полную bounded модель planned bytes, provenance, scope,
сохранность foreign projection и EOF, Port cardinality и конфликтующие явные
ListenAddress. Он **не** выдаёт plannedMain с прежними Include за полную native
проверку: pre-CAS native execution всего нового графа не реализован. После полной
публикации обязательны native `sshd -t/-T`, protected RO snapshot всех точных
inputs, единственная verified activation и persistent proof после cleanup.
Adapter разрешает только перечисленные installed states; остальные file identities,
metadata и exact manifests не могут измениться. Directory timestamps могут меняться
от собственной rename; identity/authority и точный состав дерева проверяются отдельно.

REFRESH сохраняет creation IDs/hashes и не заменяет неизменные Include-файлы.
Новый активный Port в разрешённом графе требует нового wrapper/transition даже
при прежнем configured value. Исчезнувшие wrappers не реконструируются.
ID-only legacy wrappers допускают прежний proven same-value no-op, но блокируют
ownership REFRESH. Прежний legacy release допускает изменённое тело при сохранении
ID; этот известный предел ID-only provenance не усилен молча.

Release читает актуальные snapshots, удаляет собственный main block, разворачивает
только сохранившиеся доказанные wrappers и сохраняет foreign edits/EOF. Известный
ownership path проверяется и после отключения его Include. Отсутствующий либо
недоступный ранее owned файл даёт явный отказ; из journal он не создаётся.
При active Port release допускается явный bounded набор восстановленных разных
портов (до16 endpoints), с прежними exact kernel/FD/generator proofs Ubuntu/ALT.
Этот режим запрещён для SelectedPolicies и не включается scalar callers.
Повторные Port/endpoints, несовместимые ListenAddress и неподдерживаемый результат
release остаются отказом. Offline release не запускает SSH и не утверждает runtime
readiness. DISABLE acknowledgement повторно проверяет receipts и отсутствие owned
элементов во всех известных файлах. Uninstall проверяет retired paths и весь
разрешённый Include-каталог, включая orphan wrappers вне активного графа.
Uninstall resource graph освобождает Port последним среди SSH owners и сохраняет
его при ошибке другого SSH release. Scalar activation contracts и конфигурационные
ENABLE/DISABLE при этом не меняются; конфликт Required edges обнаруживается до release.

Native-тесты выполняются только в disposable systemd-контейнерах; общей WSL kernel
матрице не приписываются гарантии пяти независимых kernels. Текущие результаты
зафиксированы в [source-bound multi-file evidence](../tests/integration/verified_config_service/openssh_native/evidence/multifile-port-lifecycle.json).
Он содержит хеши исходников, harness, ELF, реальных пакетов и сырых отчётов;
объёмные raw reports остаются локальными build artifacts.


## Manager.Environment I1 — результаты проверки

База `27f974394afab1439e7eac847baab67bbaadd2db`; production изменён только
SSH adapter. [Компактные receipts](ssh-manager-environment-validation.json)
содержат source/binary/image/report hashes и ограничения; raw evidence —
ignored `build-ssh-i1/PROFILE/evidence`.

| Native userspace | Default SSH regression | Multi-file Port apply/repeat/REFRESH/verified release |
|---|---|---|
| Debian12 | 30 generic +59 adapter +24 module groups PASS | PASS |
| Debian13 | 30 generic +59 adapter +24 module groups PASS | PASS |
| Ubuntu24.04 | 52 groups PASS | PASS |
| Ubuntu26.04 | 52 groups PASS | PASS |
| ALT p11 | 65 groups PASS; stock simple/EXTRAOPTIONS/keygen preserved | PASS |

Дополнительно Ubuntu26:3 accepted environment profiles,21 full-contract
interference checkpoints и1 pre-save unknown-key refusal PASS. Настоящий
current-build CMake-installed daemon/fic-cli проверен с R1 baseline и
reported XDG: apply/owned block/journal/new process/kernel listener/-t/-T,
repeat без изменений, RuntimeVerified disable и byte-exact restore — PASS.
Это не package-manager install proof и не проверка аутентификации/сессий SSH.
Все mutations происходили в guarded disposable Docker, не на SSH-only ВМ.
Userspaces используют общий Docker/WSL kernel, не пять независимых VM kernels.

Полная Ubuntu26 сборка PASS. Полный CTest с корректными Git trust/capabilities:
220 PASS,2 FAIL,4 opt-in native SKIP из226. Оставлены несвязанные baseline
failures: incident_state_lifecycle_static_checks (устаревшая RPM manifest
проверка, воспроизведена на чистой базе) и identity_policy_hierarchy_tests
(PAM-only target ожидает Recommended вместо действующих Required).
PAM/package implementation и эти тесты в I1 не исправлялись.

SSSD retained source-bound I3/I4/I5 и historical I6 gates PASS без новых
SSSD native запусков. PAM I6 current-source evidence gate корректно отказывает:
его receipts не соответствовали уже I1 base. Старые hashes/results и gates
не менялись; I1 не объявляет историческую матрицу проверкой текущего HEAD.
## Debian 13 staged MFA

An explicit `SshVerifiedActivationRequest::MfaRequirement` activates the
Debian 13 MFA checks. `admitMfaPlan` binds metadata to caller-supplied
byte references on an active service. `validateMfaPlan` projects the new
main file in the existing snapshot verifier and checks the candidate before
CAS. The managed block planner edits its complete MFA set in memory and
checks caller-supplied provenance before changing any reserved block.
The existing activation path then rechecks inputs before publication, in
the published snapshot, and after startup and cleanup.

For first activation, the caller can supply a `PamSshMfaCandidate` to
`validateMfaPlan`. The two paths must be absent from the trusted PAM
configuration and its closed reference manifest. The adapter renders the
canonical files from the inherited `sshd` PAM service and the staged
topology. It compares the requested bytes with that rendering before
proving the projected auth graph, inherited non-auth graphs and incident
gate. It repeats the proof inside the protected baseline snapshot.

The MFA requirement uses the same reference graph and runtime generation
as the SSH adapter. In addition to the normal SSH inputs it requires the
actual PAM source files, resolved modules, NSS inputs and effective SSSD
configuration when applicable, TOTP credentials, and faillock configuration
for the declared strategy. The proof checks the dedicated authentication graph,
preserved non-auth graphs and target incident account gate. SSH semantics
require the closed global MFA directive set plus `sshd -t`, global `sshd -T`,
and contextual `sshd -T -C`. Receipt evidence includes the composite
reference identity and the confirmed systemd invocation and main PID.
Requests with MFA repeat verified activation instead of reusing a cached
receipt because a reload can retain the systemd invocation and main PID.

The TOTP directory is an exact snapshot input, including an empty
inventory. For the SSSD route the SSH snapshot can pin `sssd.conf` and
the exact `conf.d` tree as separate roots. This also proves the absence
of an unlisted drop-in when `conf.d` is empty. An SSH request carrying both
the SSSD drop-in root and TOTP root has a limit of 17 controlled roots to
cover the three stock host-key pairs, faillock and SSSD. The remaining SSH
snapshot size and topology limits apply.

Ordinary reference capture and Port graph planning accept a typed
`SshMfaReference` with the requirement and the caller-authorized PAM
references. Those inputs participate in the same snapshot and generation
checks as the SSH files. The production caller supplies the obligation
and establishes ownership before deriving the references.

The Debian 13 daemon captures the MFA obligation from the trusted
`IDENTITY_ACCESS.conf` MFA generation and checks the corresponding technical journal ownership. Ordinary SSH settings still come from a separately pinned `NET.conf` generation.
The requirement flows through ordinary and periodic apply, Port graph
publication, ordinary rollback and release. Runtime re-verification for
MFA accounts for starts in the adapter's bounded systemd restart budget.
Explicit policy disable and daemon-owned package removal can derive an MFA
release plan. During package removal, ordinary SSH transactions derive their
post-MFA reference only after confirming the UNINSTALLING generation,
terminal or absent ownership and physical absence. Startup and periodic
apply continue to require proven MFA for a saved ENABLE.


### Атрибуты снимков PAM-модулей

Debian 13 SSH MFA помечает для executable mappings только канонические
каталоги из платформенного списка PAM module roots. Это назначение входит
в проверку поколения SSH inputs и применяется в activation и snapshot
validation. Отдельные mounts этих каталогов публикуются с `ro,nosuid,nodev`,
а PAM configuration, TOTP, NSS, SSSD и SSH configuration сохраняют также
`noexec`. Источник с административным `noexec` отклоняется. Содержимое,
metadata и identity каталогов PAM-модулей проверяются в том же снимке.
[Контракт активатора](verified-config-service-activator.md#атрибуты-публикации-pam-модулей).

## Согласование с Incident Response на Debian 13

[Исследование ACTIVE и MFA v2](mfa-v2/incident-ssh-11-5d3b.md) разделяет
подтверждение конфигурации при остановленной службе и выдачу нового
runtime receipt после её восстановления. Штатная остановка и возврат
listener остаются во владении Incident Response.
