# Grace B — G1, privileged unlock, root DM и configuration G2-E

> G1 принят. G2-B/G2-C стабилизированы для KDE X11 и XFCE X11:
> одна полная privileged PAM transaction, service-specific checks, approved
> closure и ownership publication. Текущие результаты и ограничения:
> [stabilization evidence](native-mfa-d13/grace-stabilization/audit.md).
> Обе политики зарегистрированы на Debian 13. См. [инструкцию](mfa-administration.md).
> G2-D добавляет initial-login seed и GDM reauthentication через штатные root workers.
> Его отдельные acceptance и ограничения: [G2-D evidence](native-mfa-d13/grace-g2d/audit.md).
> G2-E завершает package ownership и configuration/apply: [итог](native-mfa-d13/grace-g2e/audit.md).
> G3 native acceptance и дополнительные сценарии F1–F5 завершены на Debian 13. См. [итоговый аудит](native-mfa-d13/grace-g3/audit.md).

## Что такое Grace B

`IDENTITY_ACCESS/PAM/mfa_unlock_grace_period` (минуты):

| Значение | Семантика |
|---|---|
| `-1` | при доказанном unlock существующей сессии OTP не требуется |
| `0` | OTP при каждой разблокировке (default) |
| `1..60` | минуты с последней успешной **полной** MFA этой же сессии |

Инварианты: пароль проверяется всегда; password-only аутентификация никогда не
продлевает окно; неуспешная полная MFA не создаёт и не обновляет доверие; новый
login всегда требует MFA, если общая MFA включена; доверие изолировано по
пользователю, сессии, incarnation и boot; повреждённое/недостоверное состояние
не даёт Grace; Grace не применяется к SSH, sudo, su, polkit и новым login; при
выключенной MFA Grace не включает MFA.

## Компоненты G1

| Файл | Ответственность |
|---|---|
| `fic/src/modules/identity_access/pam/PamUnlockSessionBinding.{h,cpp}` | boot id, `UnlockSessionIdentity`, правила пригодности сессии, direct binding, ограниченный fallback, повторная проверка |
| `fic/src/modules/identity_access/pam/PamUnlockGraceState.{h,cpp}` | формат runtime state, строгий парс, безопасное чтение/атомарная запись, монотонность timestamp и generation |
| `fic/src/modules/identity_access/pam/PamUnlockGraceDecision.{h,cpp}` | `CLOCK_BOOTTIME`, разбор значения политики, выбор PASSWORD/FULL, повторная проверка решения |

Все три компонента используют только `fic-core` и libsystemd (`sd-login`); они не
линкуют policy engine, `MutationJournal`, coordinator или daemon infrastructure.
Они собраны и в daemon (через общий `SRC_FILES`), и в отдельных unit-тестах, но
**не имеют production call sites** на этапе G1.

Переиспользовано из существующего кода:

* `fic/core/fs/SecureStateFile.h` (`readSecureFileBounded`, строгая цепочка
  доказательств чтения, `requireSingleLink`, bound размера);
* `fic/core/fs/AtomicFileWriter.h` (atomic replace + directory fsync,
  `EnforceProvided`, `expectedTargetState`, `rejectSymlink`,
  `removeIfCurrentState`);
* `fic/core/fs/RootControlledDirectory.h` (физически доверенный путь);
* `fic/core/runtime/FicPathDefaults.h` (`MFA_GRACE_RUNTIME_DIR`, добавлен в
  `cmake/FicInstallLayout.cmake` как `/run/fic-mfa-grace`);
* семантика session incarnation из logind: свойство `TimestampMonotonic`
  (`CLOCK_MONOTONIC`, микросекунды) объекта
  `org.freedesktop.login1.Session`, читаемое по D-Bus (`Manager.GetSession` +
  property) — те же вызовы, что делает `SystemLogindClient`. Через sd-login это
  значение недоступно: `sd_session_get_start_time()` появился только в systemd
  254 и возвращает **CLOCK_REALTIME**, поэтому как incarnation не используется.

Собственный filesystem framework, СУБД, daemon, IPC server, новый journal owner
и отдельный time daemon не вводились.

## Наличие валидной структуры данных не является доказательством MFA

**Валидная запись Grace state не доказывает успешную MFA.** Она означает только,
что доверенный writer однажды сохранил timestamp. Достоверная фиксация результата
полной MFA (root-controlled graph proof + actual OTP receipt + aggregate auth
success) и approved graph snapshot — обязанность G2. Хранилище не проверяет
пароль, OTP, сессию и не принимает решение о PAM результате.

## Runtime state

Один файл на пару (пользователь, сессия): `<MFA_GRACE_RUNTIME_DIR>/<uid>-<sid>`.
Каталог создаёт доверенный вызывающий компонент (0700, root:root); библиотека его
не создаёт. Точный формат тела (LF-терминированный, один ключ на строку, без
дубликатов, без неизвестных ключей, ≤ 512 байт):

```text
schema=1
boot=<boot id ядра, 8-4-4-4-12 hex>
uid=<десятичный, не root>
sid=<logind session id>
incarnation=<десятичные микросекунды logind TimestampMonotonic>
generation=<десятичная MFA activation generation>
full=<десятичные наносекунды CLOCK_BOOTTIME последней полной MFA>
```

`full=0` — не timestamp и отвергается. Wall clock и floating point не
используются. Сериализация/парсинг: `serializeUnlockGraceRecord`,
`parseUnlockGraceRecord`, `validUnlockGraceRecord`.

### Что гарантирует хранилище

* **контракт каталога** доказывается до чтения записи, до создания lock-файла и
  до публикации: физически доверенный путь (`openRootControlledDirectory`) плюс
  точные owner/group/mode каталога из `UnlockGraceStorePaths::production()`
  (0700 root:root). Каталог, не прошедший проверку, недоверен: чтение даёт
  `Unreadable`, запись — `Failed`, поэтому успешная запись не может быть
  опровергнута следующим чтением;
* каждое чтение доказывает родительский каталог, single-link, размер и
  стабильность содержимого через один дескриптор; всё недоказанное —
  `Absent`/`Corrupt`/`Unreadable`;
* чтение сравнивает boot id, uid, session id, incarnation и activation
  generation — запись нельзя применить к другой identity;
* запись атомарна (temp + rename + directory fsync) и публикует 0600 root-private
  метаданные;
* **запись и удаление** сериализованы exclusive lock внутри проверенного каталога
  (сам lock-файл — 0600, single-link, root-private regular file), поэтому
  параллельные завершения не откатывают timestamp, а результат старой
  generation не перезаписывает новую;
* **чтение намеренно без блокировки**: публикация — это `rename(2)`, читатель
  видит либо старый, либо новый inode, а secure-read цепочка отвергает тело,
  изменившееся под ним. Блокировка на каждом чтении добавила бы только
  contention на пути unlock.

### Что обязан обеспечить вызывающий

* что полная MFA действительно succeeded для этой сессии (graph proof, OTP
  receipt, aggregate success) **до** `write()`;
* что переданная activation generation — опубликованная authoritative и
  монотонно возрастает;
* что identity получена из доверенного binding, а не из окружения или
  client-supplied строки;
* создать каталог состояния с правами 0700 root:root.

### Семантика ошибок

| Статус | Значение |
|---|---|
| `UnlockGraceReadStatus::Valid` | доказанная запись этой identity и generation |
| `Absent` | объекта нет (или каталог хранилища отсутствует) — доверия нет |
| `Corrupt` | присутствующий объект с недопустимым телом/схемой/полем |
| `Mismatch` | корректная запись другой boot/uid/session/incarnation/generation |
| `Unreadable` | доверие установить нельзя: ошибка I/O, недоверенный каталог или метаданные файла |

Различаются: отсутствующая запись (`Absent`), повреждённое тело в корректном
хранилище (`Corrupt`), ошибка чтения и недоверенные метаданные файла
(`Unreadable`), недоверенный каталог (`Unreadable` для чтения, `Failed` для
записи). Восстановление повреждённой записи после новой доказанной полной MFA
разрешено (чужая/повреждённая запись заменяется под lock), но недоверенный
каталог не является «обычным отсутствием» и запись в него не выполняется.

Только `Valid` может дать Grace. При этом ошибка чтения/записи runtime state
**не является** результатом аутентификации: G2 не должен превращать её в
«неверный пароль», «неверный OTP» или «неуспешную полную MFA». Результат
аутентификации и результат обновления необязательного доверительного состояния —
разные операции.

| Статус записи | Значение |
|---|---|
| `Written` | запись опубликована (в `detail` отмечается неподтверждённая directory durability) |
| `RefusedStale` | уже есть равный/более новый timestamp той же generation или более новая generation |
| `Rejected` | запись не может представлять доверие (невалидная identity, `full=0`) |
| `Failed` | ошибка записи (I/O, недоверенный путь/метаданные, нет каталога) |

`UnlockGraceStore::remove()` возвращает true, если состояние отсутствует после
операции; чужое или недоказуемое тело он не удаляет.


## Время

Единственный источник возраста доверия — `boottimeNanoseconds()`
(`CLOCK_BOOTTIME`, наносекунды, `uint64_t`). Ошибка clock API возвращает
`std::nullopt`; ноль не подставляется (ноль поместил бы любую запись в будущее).
Арифметика защищена от overflow/underflow, timestamp из будущего отвергается, а
граница окна принадлежит истёкшей стороне: `elapsed < minutes * 60s` — Grace,
`elapsed == window` — уже истекло. Wall clock не используется.

Логика, зависящая от времени, принимает `now` явно (`UnlockGraceFacts::
nowNanoseconds`), поэтому тесты детерминированы без `sleep`.

## Session identity и binding

`UnlockSessionIdentity { bootId, uid, sessionId, sessionIncarnation }`.
Incarnation — авторитетный `TimestampMonotonic` (микросекунды) из logind; один
строковый SID не является доказательством identity. `uid == 0` недопустим.

Пригодная сессия (`suitableSession`): uid совпадает, `type ∈ {x11, wayland}`,
`class == user`, `state ∈ {online, active}`, `Remote == false`, incarnation
известна и не равна нулю. Сессия **не** выбирается по Active, LockedHint, номеру
display, tty, seat, окружению или порядку перечисления. Неизвестное свойство
делает сессию непригодной (fail closed).

`resolveUnlockSessionBinding(source, pid, sessionUid, scope)` — определяет
принадлежность процесса к сессии. `sessionUid` — UID **владельца сессии**, а не
UID вызывающего процесса: root-owned GDM worker разблокирует пользовательскую
сессию и передаёт UID пользователя. Root-owned сессия (`sessionUid == 0`)
доверия не несёт.

* `scope == DirectOnly` — требуется прямая kernel/logind привязка; fallback
  запрещён (initial login, GDM reauthentication);
* `scope == OwnUidUnlockFallback` — прямая привязка приоритетна; fallback
  разрешён **только** при доказанном `ENODATA` и только для не-root session
  owner.

Результаты различаются: `Bound`, `Unbound`, `Unsuitable`, `Error`. Неподходящая
прямая привязка **никогда** не приводит к поиску другой сессии. Fallback требует
ровно одну пригодную живую локальную графическую сессию того же uid; при
неоднозначности, пустом списке, ошибке enumeration или property lookup binding не
выдаётся.

`recheckUnlockSessionIdentity(source, expected)` проверяет только **актуальность**
ранее установленной identity: тот же boot, существующая сессия, та же incarnation,
тот же uid, всё ещё пригодное состояние. Замену сессии он не ищет.

| Операция | Ответственность |
|---|---|
| `resolveUnlockSessionBinding()` | определить принадлежность процесса к сессии (direct binding либо разрешённый uniqueness fallback) |
| `recheckUnlockSessionIdentity()` | проверить, что ранее установленная identity всё ещё актуальна |
| G2 helper | повторно доказать условия **исходного** binding (direct vs fallback, тот же живой вызывающий процесс в этой сессии) перед завершением аутентификации |

`recheckUnlockSessionIdentity()` **не** заменяет повторное доказательство
исходного binding: совпадение identity не доказывает, что caller по-прежнему
привязан к сессии тем же способом.

Session resolver определяет только identity и пригодность. Он не проверяет
пароль/OTP, не считает MFA успешной, не создаёт Grace state и не принимает
решение о PAM результате.

## Выбор PASSWORD/FULL

`decideUnlockAuthentication(facts)` — чистая функция (без I/O и чтения часов):

1. MFA выключена → `PasswordOnly` (`MfaDisabled`).
2. Значение политики недопустимо → `FullMfa` (`InvalidGracePeriod`).
3. Операция не является поддерживаемым unlock существующей сессии → `FullMfa`
   (`NotExistingSessionUnlock`).
4. Session binding не доказан → `FullMfa` (`SessionUnbound`).
5. `0` → `FullMfa` (`GraceDisabled`).
6. `-1` → `PasswordOnly` (`AlwaysGrace`), timestamp и часы не требуются.
7. Положительное значение: `trustStatus != Valid` → `FullMfa`
   (`TrustMissing`/`TrustUnusable`/`TrustIdentityMismatch`); `trustGeneration !=
   activationGeneration` → `FullMfa` (`TrustIdentityMismatch`); нет часов →
   `FullMfa` (`ClockUnavailable`); `lastFull > now` → `FullMfa`
   (`TrustTimestampInvalid`); `elapsed < window` → `PasswordOnly` (`WithinGrace`),
   иначе `FullMfa` (`TrustExpired`).

Applied MFA state передаёт доверенный компонент G2 (решение не читает
пользовательскую конфигурацию и не отличает desired от applied).

Допустимые канонические значения политики: `-1`, `0`, `1`…`60`. `-01`, `00`,
`01`, `+5`, `5.0`, значения вне диапазона и любые нецифровые формы отвергаются —
неканоническое значение никогда не даёт Grace.

`existingSessionUnlock` описывает **операцию** и UID владельца сессии, а не UID
процесса. Доказанная GDM reauthentication существующей пользовательской сессии —
это unlock (root-owned worker действует от имени пользователя) и может давать
Grace; UID-only fallback для GDM по-прежнему запрещён (DirectOnly).

## Повторная проверка

`recheckUnlockGrace(initial, current)` отвечает, действует ли ранее принятое
`PasswordOnly`-решение при текущих фактах (окно, binding, generation,
конфигурация, доступность state). Функция ничего не пишет и timestamp не
обновляет; `FullMfa`-решение она никогда не ослабляет. Если окно истекло во время
password-only attempt, этот attempt перестаёт удовлетворять Grace, следующая
попытка начинает FULL, а уже введённый пароль не переинтерпретируется как
объединённый password+OTP — это применяет G2.

Границы контракта: функция переоценивает только **применимость Grace** и не
сравнивает две стадии попытки. Равенство activation generation, configuration
revision и session binding между начальным и текущим состоянием обязан доказать
доверенный вызывающий компонент G2; если он не может это доказать, повторная
проверка считается неуспешной. Эти обязанности выполняет transaction context
G2 helper; формат и чистая семантика G1 store/decision не меняются.

## Activation generation и конфигурация

Запись относится к конкретной MFA activation generation; DISABLE → ENABLE даёт
новую generation и не возвращает прежнее доверие. Изменение длительности окна —
не новая MFA: новый threshold применяется к существующему timestamp (см.
`threshold()` в `PamUnlockGraceDecisionTests`). `0` не использует доверие, `-1`
не требует timestamp, но требует binding.

### Applied MFA state (G2)

Authoritative applied state публикуется существующим System owner:
`PamMfaActivationState.{h,cpp}`, файл `FIC_DATA_DIR/mfa-activation.state`
(root:root, 0600, strict body, atomic replace). Запись создаётся
`PamSystemMfaTransaction` **после** успешной публикации и проверки
(`verifyDebian13SystemMfa`) и содержит:

| Поле | Семантика |
|---|---|
| `activation` | identity активации — id journal mutation, владеющей опубликованной топологией |
| `applied` | MFA реально применена (не желаемое значение конфигурации) |
| `generation` | поколение активации; сохраняется при идемпотентном reapply, растёт при новой активации |
| `revision` | ревизия конфигурации; +1 при изменении applied grace value, generation не меняется |
| `grace` | применённое validated значение `mfa_unlock_grace_period` (−1..60); default 0 |
| `graph` | sha256 fingerprint проверенных auth resources (три профиля + SSSD-флаг + имена профилей) |

`activation` — это authoritative activation identity **существующей** System MFA
транзакции (journal mutation): она стабильна при `confirmPreparedOrApply` reapply
и меняется при новой активации. Отдельная БД поколений не вводится.

Семантика generation/revision:

| Событие | generation | revision |
|---|---|---|
| идемпотентный reapply (та же `activation`) | не меняется | не меняется |
| изменение applied grace value | не меняется | +1 |
| изменение approved graph fingerprint | не меняется | не меняется (digest сам обнаруживает изменение) |
| новая активация (другая `activation` или недостоверная запись) | строго больше любой generation этого boot | +1, если изменился applied grace value |

Поэтому новая активация не может получить прежнюю generation ни после
неудачной публикации release state (запись осталась `applied` со старой
identity), ни после потери/повреждения записи: при недостоверном прошлом
generation сеется из boot clock, который строго больше любого уже
использованного значения этого boot. Runtime Grace state (boot ID + SID +
incarnation + UID + generation) при этом остаётся валидным — он описывает
пользовательскую полную MFA, а не конфигурацию.

Свойства:

* невозможность подтвердить applied proof возвращается как ошибка; уже
  выполненные PAM/journal effects не объявляются откатившимися. Helper не
  запускает неподтверждённый граф даже в FULL. Видимая authoritative запись
  после rename с неподтверждённым fsync отдельно обозначается WARN;
* публикация не оставляет «полузаписанного» состояния:
  * conflict (в т.ч. `EEXIST` при первой exclusive-создании) — ничего не заменено;
  * отказ до физической установки — ничего не заменено;
  * fsync каталога после `rename` не подтверждён — запись видима и
    authoritative для работающей системы, но не durable: после crash Grace
    недоступна;
* перед NEW activation и release предыдущая запись **durably инвалидируется**
  (`publishReleased`); если это невозможно, физическая PAM mutation не начинается.
  Это fence перед изменением, а не обещание исправить две failed writes позднее.
  Same-owner reapply сохраняет generation/revision; изменившийся digest сам
  инвалидирует старый контекст;
* `applied=0` или отсутствие записи означает «Grace недоступна», а не «MFA
  выключена»;
* runtime Grace state в MutationJournal не входит, отдельного owner нет;
* fixture-тесты транзакции не трогают host state: `activationStateFile`
  пустой ⇒ публикация пропускается.

`state` — производная запись о доказанной публикации, не authentication ticket.
`graph` — fingerprint фактической structurally approved closure. Digest не
заменяет semantic verifier; producer и runtime reread описаны в G2-C ниже.

### Runtime store directory (packaging)

`/run/fic-mfa-grace` создаётся package-механизмом, а не кодом daemon'а:
отдельный tmpfiles fragment `fic/src/resources/tmpfiles/fic-mfa-grace.conf.in`
(`d @FIC_MFA_GRACE_RUNTIME_DIR@ 0700 root root -`), который ставится рядом с
`fic.conf` и активируется в `postinst`/`post` (`systemd-tmpfiles --create`).
Существующий `fic.conf` (0755 root:root) не меняется: store требует
собственный каталог 0700 root:root, а static check фиксирует оба контракта.

### Privileged authentication transaction (G2-B)

Established `common-auth` gate использует OTP-only path. Новый outer proxy
вызывает `pam_fic_unlock_totp.so transaction [forward_pass]`; роль задаётся
утверждённым PAM service, а не caller. Отказ нового path не запускает старый.

Одна попытка — один SUID `fic-unlock-totp`, один PAM handle:

1. Helper проверяет applied activation, approved closure и native session
   binding, выбирает FULL/PASSWORD до prompt. Недоказанный граф запрещает
   transaction; отсутствие подходящей сессии допускает FULL без записи trust.
2. Helper запускает fixed service `kde` или `xfce4-screensaver` через
   `pam_start_confdir` в full/password каталоге. Внутри — перенесённые
   обязательные service gates и **живой** `@include /etc/pam.d/common-auth`
   (Debian patch 031). Клона Primary нет.
3. Root gate отмечает фактический OTP stage. Receipt module достижим только
   после строгого OTP rule. Helper проверяет aggregate `pam_authenticate`,
   конечный PAM_USER/NSS UID и завершает PAM handle.
4. Обязательные receipt/context/binding проверки выполняются до terminal
   result. Ошибка optional clock/cache storage даёт успешную аутентификацию
   без нового trust; mandatory failure — отказ.
5. Adapter принимает один final result, EOF и нормальный exit(0). Только
   после этого он возвращает PAM_SUCCESS и передаёт plain password optional
   wallet consumer. Combined suffix снимается только с combined prompt;
   PASSWORD сохраняет весь пароль, включая последние шесть цифр.

Adapter использует `fork` + `socketpair` + `execve`, проксирует prompts и не
передаёт helper доверенные UID/SID/mode/receipt. CLI style влияет только на UI.

| Направление | Кадр |
|---|---|
| adapter → helper | `v2 mode` |
| helper → adapter | `v2 mode password` / `v2 mode full` |
| adapter → helper | `v2 style single` / `v2 style interactive` |
| helper → adapter | `v2 prompt combined` / `v2 prompt password` / `v2 prompt otp` |
| adapter → helper | значение |
| helper → adapter | `v2 result ok` / `v2 result domain` / `v2 result fail` |

Общий `UnlockBridgeTransport` владеет LF framing, bounded frames, absolute
180 s deadline, partial IO/EINTR, MSG_NOSIGNAL и terminal EOF. Child wait
ограничен; protocol failure приводит к прекращению child. Established OTP-only
контракт: шесть цифр с LF, молчание и exit status. Никакого fallback на него
после неуспешной transaction нет.

### Receipt, session binding и OTP admission

Linux-PAM запрещает application вызывать `pam_get_data`: из helper после
`pam_authenticate` этот вызов даёт PAM_SYSTEM_ERR. Поэтому receipt и stage
живут в helper-owned `UnlockPamContext`, переданном через same-process
`PAM_CONV.appdata_ptr`. Это не wire input и не caller assertion.

`pam_fic_unlock_stage.so` принимает `role=skip` / `role=receipt` только после
проверки kernel credentials и inode установленного root-owned SUID helper.
Skip позволяет common-auth gate перепрыгнуть **только** Google rule. Primary,
empty-password guard и faillock остаются обязательными. Receipt требует actual
OTP stage; повторный receipt запрещён. Helper дополнительно требует OTP answer
и захваченный admission lane. Lane захватывается после пользовательского
ввода, перед actual OTP verification; ожидание ввода его не держит.

Local FULL требует receipt даже без session binding. Для bound FULL completion
повторяет исходный direct binding либо ENODATA/unique-local-session predicate,
identity/incarnation, activation generation/revision и graph digest. PASSWORD
повторяет своё исходное решение и фиксированный deadline. Неверный пароль,
неверный OTP, отмена и PASSWORD не создают и не продлевают trust.

### Bounded renderer и existing System ownership (G2-C)

Поддерживается ограниченный каталог KDE/XFCE. Renderer допускает ровно одно
подключение common-auth, известные mandatory nologin/user!=root gates и
optional wallet rules после authentication. Неизвестный auth control/module,
неожиданный auth в non-auth include и неоднозначная topology дают отказ.
Non-auth sections сохраняются. Mandatory service gates переносятся внутрь
обоих private graphs; outer исполняет одну mandatory transaction proxy и
optional wallet consumers, без второй проверки Primary.

Verifier проверяет exact bounded projection/private bodies и доказывает оба
эффективных графа существующим System MFA symbolic interpreter: обязательный
Primary, empty-password/faillock semantics; FULL требует положительный OTP,
PASSWORD не получает OTP evidence. Runtime metadata модулей проверяется
отдельно: configuration digest не является binary attestation.

Digest включает самостоятельный `fic-empty-password` как зависимость
common-auth и маршрутов диспетчеров входа. Для этого файла канонические
neutral и active со штатным guard и корректным номером мутации имеют
одинаковое представление. При действующей MFA этот guard дублирует inline
проверку, поэтому его включение и освобождение сохраняют доказательство
Grace. Проверки доверенности файла сохраняются. Любые другие байты меняют
digest. Для доказательства, опубликованного старой версией с активным
standalone slot, нужен штатный повторный apply MFA.

Пакет устанавливает pristine private templates; System backend публикует
service-specific bodies и outer projection через существующий
`PamConfigFileTransaction` CAS. Witness привязан к **existing System mutation
id**, содержит origin и точные исходные bytes; третьего owner нет.

* Existing `/etc/pam.d` service восстанавливается по исходным bytes.
* Если `/etc/pam.d/kde` отсутствует, stock `/usr/lib/pam.d/kde` служит источником
  policy-owned override. Vendor никогда не записывается. Создание exclusive;
  release условно удаляет только свой override, открывая vendor service.
* Optional DE может отсутствовать. Presence/absence и vendor source входят в
  closure. Исчезнувший vendor reconcile освобождает override; изменённый vendor
  требует release/re-enable. Foreign file/race/drift не принимается во владение.
* Весь bounded domain проверяется до первой записи. Durable witness публикуется
  раньше private mutation, при release удаляется последним. Partial failure
  сохраняет owner для штатного recovery; released route не воскрешается.
  Missing/unmanaged outer требует exact pristine private proof. Уже видимое
  pristine тело подтверждается CAS durability barrier до удаления witness.

Перед NEW activation и release старый applied proof **durably инвалидируется**.
Если это невозможно, физическая PAM mutation не начинается. Повторный apply
того же owner сохраняет generation/revision. Неудачная публикация derived
proof после фактического PAM apply возвращает явную ошибку, а не обещание
отката persistent state.

### Approved closure

`PamMfaAuthGraph` читает root-controlled, single-link, bounded 0644 ресурсы:
System profiles, transitive common-auth dependencies, optional actual outer
services (local/vendor), service dependencies, четыре private envelope и
legacy OTP-only service. Проверяются installed module metadata. Digest — SHA256
length-framed configuration bytes с proven optional absence. Daemon публикует
его только после semantic/ownership proof, helper перечитывает closure перед
mode selection и completion. Mismatch запрещает неподтверждённую transaction.

### Границы этапа

Native результаты относятся к явно перечисленным сборкам, PAM и DE в
[stabilization evidence](native-mfa-d13/grace-stabilization/audit.md).
Они не означают завершения всего G2/G3. Initial login и GDM reauthentication
добавлены отдельным G2-D этапом ниже. Тогда native driver задавал applied Grace
через внутренний store API. С G2-E используется штатный configuration/apply.

## Root DM lifecycle (G2-D, Debian 13)

`pam_fic_mfa_session.so` работает в штатных root workers SDDM, LightDM и
`gdm-password`. Это PAM module, не SUID application. Один `pam_set_data` context
принадлежит handle; новая authentication сбрасывает attempt/receipt/candidate,
сохраняя ownership уже созданной initial session. Допуск проверяет installed
worker inode/metadata, root credentials, namespaces/root filesystem, service,
canonical NSS UID и approved applied graph. Имя процесса, TTY и environment
не являются самостоятельными доказательствами. Неизвестный клиент сохраняет
обычную FULL цепочку; известный worker контролируемого non-root пользователя
без approved authority/graph получает
отказ. Ошибка session binding сама по себе допускает FULL без trust.

Initial login всегда FULL, включая Grace `-1`. Actual common-auth gate отмечает
OTP stage; обязательный outer auth-tail после доказанной strict Google цепочки
создаёт receipt и candidate. Это ещё не aggregate success. Известный DM вызывает
`PAM_ESTABLISH_CRED` только после успешных authentication/account stages. После
`pam_systemd` session hook однократно потребляет candidate и использует только
`DirectOnly`: собственный UID сессии, boot, SID, incarnation, native graphical
class=user, local/live. UID enumeration fallback запрещён. Timestamp берётся из
CLOCK_BOOTTIME в auth-tail; поздний session hook не начинает новое окно.

Initial handle запоминает точную identity и удаляет её trust при close/end,
включая `pam_end(..., 0)` после позднего session failure LightDM. Запись может
кратковременно появиться внутри session phase до более позднего отказа: глобальная
атомарность PAM login не обещается. Reauthentication handle этой ownership не
имеет и не удаляет исходный trust. Принудительное убийство процесса без PAM
callbacks может оставить физический orphan; G1 отказывает завершённой/чужой
identity. Session monitor и глобальный GC не добавлены.

Для `gdm-password` direct binding существующей пользовательской сессии отличает
reauthentication от initial login. PASSWORD выполняет тот же обязательный Primary,
не получает receipt и не продлевает timestamp. Completion повторно проверяет
UID/binding, generation/revision, actual graph и положительное окно в auth-tail,
до возврата `pam_authenticate`. Штатный GDM игнорирует authorization и setcred
errors при reauthentication; эти callbacks не используются как обязательная
граница отказа PASSWORD. FULL refresh после `PAM_REINITIALIZE_CRED` требует
actual receipt и известного aggregate **authentication** success lifecycle.
Существующая семантика account authorization GDM не изменяется.

Короткая SH lease applied-context сериализует completion/recheck + G1 write с EX
publication/invalidation. Ни одна lease не удерживается при вводе credentials.
Optional G1 storage/clock/lease failure не делает правильную FULL ошибочной;
нулевой timestamp запрещает write, сохраняя initial lifecycle ownership.
Обязательные receipt/context proofs этим не отменяются. PASSWORD без completion
lease либо после expiry/context change отклоняется; следующая попытка выбирает
режим заново. Lock order: applied context → G1 store.

Три bounded projections сохраняют live common-auth и штатные обязательные gates,
account/session/password sections. Они используют существующий System owner,
inline provenance, CAS/compensation/durable release; private Primary не создаётся.
Отсутствующему DM service не синтезируется. Неизвестные session modules, jumps,
sufficient/done/reset paths отвергаются; stock common-session priming jump допускается
только вокруг его deny. Approved closure включает root services, session dependencies,
installed module и worker metadata. Это package/root trust boundary, не binary attestation.

G2-D отдельно не подтверждает другой GNOME protocol и suspend/resume.

## Package и System ownership (G2-E.2)

KDE/XFCE FULL/PASSWORD envelopes теперь являются исключительно policy-owned
ресурсами в `DATA_DIR/unlock-pam{,-password}`. Package устанавливает пустые
доверенные parent directories; immutable templates — существующие compiled
renderer constants. Legacy OTP-only service остаётся в SHARE_DIR. Upgrade не
выполняет release/reapply и не перезаписывает active graph. System outer witness
публикуется до exclusive creation; release удаляет private files durably до
удаления witness. Неполная release допускает retry; normal reapply не исправляет
утерянные под witness файлы. Foreign resources не adopt-ятся.

Read-only inventory и ограничения supported new-to-new upgrade описаны в
[package lifecycle](package-lifecycle.md#debian-13-mfa-resource-ownership-g2-e2),
варианты решения — в [G2-E design](native-mfa-d13/grace-g2e/design.md).

## Внутренний configuration/apply путь (G2-E.3)

В D13 `IDENTITY_ACCESS.conf` содержит внутреннее
`mfa_unlock_grace_period.value=0`. Отсутствие value означает `0`. Единственный
feature enable gate — `mfa_required.status`; отдельного Grace mode нет. Значение
читается независимо от companion `.status` (generic ModuleConfigFileHandler при
сохранении может добавить DISABLE). GUI и CLI изменяют значение через обычный policy API.
Прямое применение параметра не запускает повторную SSH activation. Общий config schema version не меняется.

`captureMfaConfiguration()` сначала доказывает существующую root:fic authority и
сохраняет CAS snapshot обоих module files, затем читает value существующим
`ModuleConfigFileHandler` и вызывает `parseUnlockGracePeriod()`. Reader semantics
остаются общими: строки с `#` игнорируются целиком, первый duplicate authoritative.
Snapshot сохраняет результат parsing: отсутствующее value даёт `0`, invalid
configured value даёт `nullopt`, без подмены нулём. Полный `applyMfa()` и companion
`applyMfaUnlockGracePeriod()` требуют valid Grace сразу после capture, до backend
effects (включая initial SSH ENABLE). DISABLE, SSH release/uninstall proofs и
обычные SSH operations не требуют Grace: они сохраняют самостоятельные проверки
configuration authority, MFA status, SSH values, CAS, journal и ownership.
Release не исправляет invalid desired configuration. Другой parser не вводится.

ENABLE и полный `applyMfa()` передают validated desired через
`PamSystemMfaTransactionOptions::unlockGraceMinutes`; после проверки topology
System вызывает `publishApplied(identity,digest,value)`. Полный reconcile сохраняет
принятый SSH activation contract с повторной проверкой listener через restart.

Изменение только companion value выполняет внутренний
`applyMfaUnlockGracePeriod()` в том же coordinator, под прежними identity → SSH →
PAM locks. Он захватывает trusted desired и доказывает текущее SSH ownership,
managed blocks и PAM inputs существующим read-only путём. Он не заявляет новую
SSH runtime attestation и не вызывает activation adapter.
`reviseSystemMfaUnlockGrace()` требует один Applied System owner, действующую
проверенную topology, совпадающую applied activation identity и **тот же** approved
graph. Затем существующий `noteGracePeriod()` под EX context lease/CAS изменяет
только value/revision. При graph drift требуется полный reconcile; duration apply
не может одобрить изменённый graph или создать новую активацию. Никаких PAM writes,
profile updater, SSH restart или очистки runtime trust. Успех этого entrypoint
означает применение companion value, а не новый readiness proof всей MFA.

Идемпотентный value apply сохраняет generation/revision; изменение value сохраняет
generation и last-full timestamp, меняя revision. Initial ENABLE использует последнее
validated desired, включая сохранённое при выключенной MFA. Отдельной модели
поколений, third owner/backend, конфигурационного файла или публичного command нет.

Desired save не является applied publication. При отказе publisher для уже
проверенного неизменного graph старое applied состояние сохраняется, операция
возвращает ошибку, новое desired не объявляется применённым. При новом/изменившемся
graph сохраняется прежний fail-closed invalidation contract. Частичный отказ
дальнейшего backend proof не объявляет уже установленные effects откатившимися.
Rename без подтверждённого fsync остаётся authoritative для работающей системы
с существующим WARN, как в общем applied-state контракте.

Когда MFA выключена, сохранение/validation companion value не запускает
coordinator и не создаёт hooks или trust. Следующий ENABLE захватывает последнее
validated desired, а generation по-прежнему новая. Runtime modules/helpers читают
исключительно applied state и никогда desired config. Все прежние route limits,
in-flight revision refusal и расчёт окна от настоящей последней FULL сохраняются.
Текущая реализация и фактически выполненные проверки: [G2-E audit](native-mfa-d13/grace-g2e/audit.md).

Итоговые native и автоматизированные проверки, включая ограничения стенда, зафиксированы
в [матрице G3](native-mfa-d13/grace-g3/acceptance-matrix.md).

G3 подтвердил работу Grace после реального guest s2idle и обе границы окна
на Debian 13 VM. Production-решение читает `CLOCK_BOOTTIME`. На этой VM
приращения BOOTTIME и MONOTONIC почти совпали, поэтому native-проверка
при существенном расхождении этих часов остаётся открытой.
См. [аудит G3](native-mfa-d13/grace-g3/audit.md).

Follow-up подтвердил native GDM/SSSD initial FULL и reauthentication,
отказ обязательного SSSD Primary внутри PASSWORD окна при недоступном
LDAP, отдельный PASSWORD после нового initial FULL на новом boot и
неизменность существующего trust при штатных SSH password/key + OTP.
[Матрица F1–F5](native-mfa-d13/grace-g3/acceptance-matrix.md#дополнительная-native-приёмка).

## Domain completion

Штатная доменная проверка credentials завершается отдельным результатом
`v2 result domain` в доверенном helper, после aggregate PAM, UID и
повторной проверки session/activation/graph контекста. Такой результат
допустим после одного обычного password prompt, в том числе в
single-input client. Local FULL по-прежнему требует OTP evidence.
Domain completion и root DM domain marker не формируют OTP receipt,
timestamp или session trust. Режимы выбора Grace сохраняются.
[Local-only контракт и evidence](native-mfa-d13/local-only/README.md).
