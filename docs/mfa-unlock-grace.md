# Grace B — внутренний фундамент (этап G1)

> Статус: **G1 завершён**. Реализованы только внутренние компоненты: runtime
> trust state, session binding, чистое решение PASSWORD/FULL и повторная
> проверка. Пользовательская политика
> `IDENTITY_ACCESS/PAM/mfa_unlock_grace_period` **не зарегистрирована**,
> `mfa_required` остаётся скрытой, PAM topology, privileged helper protocol,
> OTP receipt, initial-login hooks, GDM adapter и publication generation
> относятся к G2/G3. Существующее поведение аутентификации не изменилось.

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
| будущий G2 helper | повторно доказать условия **исходного** binding (direct vs fallback, тот же живой вызывающий процесс в этой сессии) перед завершением аутентификации |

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
проверка считается неуспешной. Publication lifecycle, coordinator integration и
новый transaction context в G1/G2-follow-up не вводятся.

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
| `grace` | применённое значение `mfa_unlock_grace_period` (−1..60); пока публикуется 0 |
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

* ошибка публикации state **не является** ошибкой apply: PAM-публикация и journal
  остаются authoritative; единственное следствие — недоступность Grace
  (обычная полная MFA);
* публикация не оставляет «полузаписанного» состояния:
  * conflict (в т.ч. `EEXIST` при первой exclusive-создании) — ничего не заменено;
  * отказ до физической установки — ничего не заменено;
  * fsync каталога после `rename` не подтверждён — запись видима и
    authoritative для работающей системы, но не durable: после crash Grace
    недоступна;
* при неуспешной публикации applied state предыдущая запись **инвалидируется**
  (`publishReleased`), иначе она могла бы продолжать выдавать Grace для
  активации, которая не была доказана; если инвалидация тоже невозможна,
  событие регистрируется в журнале FIC как ERROR, а Grace остаётся закрытой при
  следующей публикации (digest/identity не совпадут);
* `applied=0` или отсутствие записи означает «Grace недоступна», а не «MFA
  выключена»;
* runtime Grace state в MutationJournal не входит, отдельного owner нет;
* fixture-тесты транзакции не трогают host state: `activationStateFile`
  пустой ⇒ публикация пропускается.

`state` — производная запись о доказанной публикации, не authentication ticket.
`graph` — fingerprint ожидаемых профилей, а не полное доказательство
production topology: approved graph proof относится к G2-C (см. ниже).

### Runtime store directory (packaging)

`/run/fic-mfa-grace` создаётся package-механизмом, а не кодом daemon'а:
отдельный tmpfiles fragment `fic/src/resources/tmpfiles/fic-mfa-grace.conf.in`
(`d @FIC_MFA_GRACE_RUNTIME_DIR@ 0700 root root -`), который ставится рядом с
`fic.conf` и активируется в `postinst`/`post` (`systemd-tmpfiles --create`).
Существующий `fic.conf` (0755 root:root) не меняется: store требует
собственный каталог 0700 root:root, а static check фиксирует оба контракта.

### Approved graph proof (G2-C)

`PamMfaAuthGraph.{h,cpp}` связывает applied state с **фактическими** auth
ресурсами, а не с ожидаемым шаблоном профилей.

* `readMfaAuthGraphSnapshot(pamDirectory)` читает через тот же trusted reader,
  что и остальной PAM-код (root-controlled каталог, regular single-link файл,
  точный режим 0644, bounded size): три System MFA профиля + live
  `common-auth`.
* `mfaAuthGraphDigest(snapshot)` — sha256 по length-prefixed framing; пустой
  digest означает «нет proof».
* Daemon публикует этот digest в applied state **после** структурной проверки
  (`verifyDebian13SystemMfa`); при невозможности прочитать ресурсы публикация
  инвалидируется (Grace закрыта), а не ослабляется.
* Helper (`resolveUnlockBridgeMode`) перед любым Grace-решением заново читает
  те же ресурсы и сравнивает digest с опубликованным. Изменённый или
  нечитаемый граф → `AppliedStateUnproven` → обычная полная MFA.

Границы: это proof о неизменности ресурсов, проверенных daemon'ом, а не
доказательство корректности графа (authority остаётся за структурным
verifier'ом daemon'а). Private envelopes KDE/XFCE и включение duplex-режима в
production adapter остаются за G2-C.2: они меняют действующую auth topology и
требуют native-проверки, которой в текущем окружении нет.

### Privileged authentication transaction (G2-B)

Одна попытка = один процесс `fic-unlock-totp` (SUID), один PAM handle:

1. helper определяет режим **до** prompt из authoritative applied state, session
   binding и G1-решения; CLI-стиль (`v2 style single|interactive`) — только формат
   ввода, не право выбрать силу аутентификации;
2. helper сам запускает фиксированный private envelope через
   `pam_start_confdir(<share>/unlock-pam[-password]/<kde|xfce4-screensaver>)`;
   envelope содержит **абсолютный** `@include /etc/pam.d/common-auth` (Debian
   patch 031), поэтому Primary UNIX/SSSD, faillock и empty-password guard — те
   же, что проверил daemon; private Primary clone отсутствует;
3. helper получает **aggregate result** `pam_authenticate()` внутри root-процесса;
4. receipt читается из того же handle (`pam_get_data`), после чего выполняется
   recheck и `publishUnlockBridgeTrust`.

Непривилегированный adapter (`pam_fic_unlock_totp.so`) делает один `fork` +
`socketpair` + `execve` и только проксирует conversation: он не сообщает ни
режим, ни результат и не является источником доверенных фактов.

| Направление | Кадр |
|---|---|
| adapter → helper | `v2 mode` |
| helper → adapter | `v2 mode password` / `v2 mode full` |
| adapter → helper | `v2 style single` / `v2 style interactive` |
| helper → adapter | `v2 prompt password` / `v2 prompt otp` |
| adapter → helper | значение (пароль или OTP) |
| helper → adapter | `v2 result ok` / `v2 result fail` |

Старый контракт (один кадр из шести цифр, молчание, exit status) сохранён без
изменений; любой другой/лишний кадр, NUL/CR, превышение размера — отказ.

### Actual OTP receipt и skip decision

Новый root-only модуль `pam_fic_unlock_stage.so`:

* `role=receipt` — последняя строка full-envelope: достижима только после
  строгого `[... default=die]` OTP-правила пакетного профиля, ставит
  transaction-local receipt в этот handle;
* `role=skip` — первая строка password-only envelope: ставит внутреннее решение
  «OTP не требуется».

Оба маркера принимаются только от установленного SUID helper (`/proc/self/exe`
совпадает по inode с root-owned 04755 файлом, `euid==0 && ruid!=0`); иначе —
`PAM_AUTH_ERR`. Skip не ослабляет Primary: FIC-gate в common-auth использует
`[success=1 ignore=ignore default=die]`, поэтому `PAM_SUCCESS` от адаптера
перепрыгивает только строку Google.

Доверие пишется **только** при `pam_authenticate()==PAM_SUCCESS` + receipt +
совпадении generation/revision/identity/digest. Password-only не создаёт и не
продлевает доверие; попытка без receipt или с изменившимся контекстом
отвергается (`fatal`), ошибка записи необязательного state — только потеря окна.

### Private envelopes и outer renderer/verifier (G2-C)

Фиксированные private envelopes (root-owned, `0644`, single link):

| Файл | Содержимое |
|---|---|
| `<share>/unlock-pam/kde`, `.../xfce4-screensaver` | `@include /etc/pam.d/common-auth` + `pam_fic_unlock_stage.so role=receipt` |
| `<share>/unlock-pam-password/kde`, `.../xfce4-screensaver` | `pam_fic_unlock_stage.so role=skip` + `@include /etc/pam.d/common-auth` |
| `<share>/unlock-pam/fic-unlock-totp` | OTP-only сервис установленного контракта |

Имена сервисов совпадают с каталогом System MFA (`kde` — single-input,
`xfce4-screensaver` — interactive), потому что профили выбирают ветку по имени
сервиса (`pam_succeed_if service in ...`); full и password-only различаются
**каталогом**, а не именем.

`PamUnlockEnvelopeRenderer` — согласованная пара render/verify для outer envelope
DE: renderer удаляет из живого сервиса include общей цепи и все outer
Primary/OTP-строки и вставляет ровно одну обязательную proxy-строку
(`[success=ok default=die] pam_fic_unlock_totp.so [forward_pass]`), сохраняя
pre-gates и optional wallet consumers и не трогая account/session/password;
verifier доказывает: ровно один proxy с правильным control и flavour, отсутствие
второго Primary/OTP и include общей цепи, сохранение каждого не-Primary правила
исходного сервиса и точные утверждённые тела private envelopes. Проверки идут
через существующий парсер PAM (`PamConfiguration::parseRulesContent`), а не
поиском строк.

**Активация выключена**: публикация outer envelopes в `/etc/pam.d` не
выполняется, пока нет native-проверки KDE/XFCE. Поэтому действующая
разблокировка не меняется.

### Approved graph proof

`PamMfaAuthGraph` считает sha256 по **фактическим** ресурсам из их реальных
каталогов: три package profile (`/usr/share/pam-configs`), `common-auth` и два
outer сервиса (`/etc/pam.d`), четыре private envelope
(`<share>/unlock-pam*`) и OTP-only сервис. Daemon публикует digest в applied
state после структурной проверки; helper перечитывает те же файлы и сравнивает —
несовпадение/нечитаемость ⇒ `AppliedStateUnproven` ⇒ полная MFA. Это proof
неизменности проверенных ресурсов, не доказательство корректности графа.

## Статус G2

Реализовано: G2-A (activation identity, generation/revision, инвалидация,
CAS/durability), G2-B (полная привилегированная транзакция, actual receipt,
trust completion), G2-C (private envelopes, renderer/verifier, approved graph по
реальным путям), G2-E.1 (runtime-каталог grace store).

Не реализовано: активация new topology (ждёт native), initial login (G2-D),
GDM reauthentication (G2-D), внутреннее значение политики (публикуется 0/последнее
применённое). Публичная регистрация `mfa_required` и
`mfa_unlock_grace_period` остаётся скрытой.
