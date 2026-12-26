# MFA v2. Административный API

Штатный backend Debian 13 принимает команду `mfa_v2` на штатном
административном сокете FIC. Требуются рабочий PolicyRegistry и
подтверждённый package state `INSTALLED`. Тот же обработчик
`Administration` используется тестовым daemon. Проверки установленных
пакетов описаны в [этапе 11.4](production-stage11.md#production-payload-debian-13-этап-114).

## Канал и запросы

Один пакет AF_UNIX/SOCK_SEQPACKET на соединение. Каталог root:root 0755,
сокет root:fic 0660. Административный доступ определяется правами подключения
к сокету. Сервер требует SO_PEERCRED и привязывает продолжение к UID,
сохраняя PID и GID для аудита. Отдельного клиентского права на primary или
ввод Enrollment Token нет. Штатный AdminAudit получает только серверные
поля события. Provisioning URI, ответы подтверждения и токены в аудит
не попадают.

Пример запроса

```json
{"api_version":1,"command":"mfa_v2","operation":"profile","profile":{"provider":"HOTP","digits":8}}
```

Эти три поля заголовка обязательны. Допустимые дополнительные поля
перечислены ниже. Цель означает пару `uid` (целое 0..4294967294) и
`user` (локальное имя). Условие записи означает `instance` и `revision`
из list. Сервер заново доказывает локальную привязку, владение и версию.
Неизвестные и повторяющиеся поля, дробные значения счётчиков, TYPE,
пути и подмена полномочий отвергаются.

| operation | Дополнительные поля | Результат при успехе |
|---|---|---|
| status | нет | profile, desired, lifecycle, generation, system, ssh, available, editable |
| resolve | user | однозначная локальная пара user и uid |
| list | нет | entries с безопасными метаданными, включая состояние привязки и массив идентификаторов keys для FIDO |
| profile | profile, необязательный preview или confirmation | при просмотре affected, grants и confirmation. При записи changed и retired |
| enable, disable | нет | в штатном daemon результат мутации и применения `mfa_required` через PolicyRegistry |
| unlock-grace-period | minutes, целое от -1 до 60 | в штатном daemon результат записи и применения `mfa_unlock_grace_period` |
| create | цель | новый ticket |
| replace | цель, условие записи, только для FIDO также key из keys | ticket замены |
| add-key | цель, условие записи | ticket второго ключа FIDO |
| remove-key | цель, условие записи, key из keys | удаление одного из двух FIDO credentials |
| confirm | ticket, только для OTP также answer из 6 или 8 цифр | Confirmed либо Working |
| poll | ticket | Working, Pending или Confirmed для FIDO |
| cancel | ticket | закрывает попытку до финального confirm |
| revoke | цель, условие записи | отзыв регистрации целиком |
| retire-orphan | прежняя цель, условие записи | удаление доказанной пары в Released |
| token-issue | цель, необязательные ttl и uses | token однократно и метаданные Grant |
| token-status | цель | current, state, для существующего Grant также grant, issued, expires, remaining |
| token-revoke | цель, grant | отзыв точно указанного Grant |

Ответ содержит api_version, ok и message. При применении через PolicyRegistry
результат различает сохранение конфигурации и применение, когда ответ
содержит поля saved и applied. Клиенту следует различать
InvalidRequest, InvalidProfile, ConfigRead, ConfigInvalid, ConfigSave,
DurabilityUnknown, Journal, NotReleased, RetirementRequired (blocking_uid),
BootstrapRequired, Partial, RecoveryRequired, Package, Authority, Stale,
LastRegistration, InvalidTicket, Busy и Storage. После неопределённой
публикации перечитать состояние. Успешный DISABLE сохраняет регистрацию.
Невалидный профиль может по-прежнему мешать status после снятия защиты.

`preview=true` возвращает число несовместимых подтверждённых регистраций
(`affected`), число несовместимых Grants (`grants`) и значение
`confirmation` для того же объекта `profile`. Запрос с `confirmation`
заново проверяет план и отклоняет расхождение как `Stale`. Прямое
изменение без подтверждения допустимо, если никого отзывать не требуется.
Если после отзыва публикация профиля не удалась, ответ об ошибке
возвращает `retired` с числом подтверждённых отзывов. При
`DurabilityUnknown` запись, на которой произошёл отказ, требует
повторной инспекции.

Объект profile требует provider. Для FIDO это единственное поле. Для TOTP
и HOTP применимы digits, algorithm, limit, interval, disallow_reuse (только
true). Только TOTP допускает period и window, только HOTP — lookahead.
Пропущенные параметры получают [значения по умолчанию](profile-contract.md).
Временной параметр window хранит радиус. Вариант целиком проходит
MfaProfile::validate. Несовместимые регистрации и Grants сначала отзывают.
Даже runtime-изменение требует Released. Совместимые агрегаты сохраняются
байт в байт. Grant связан с полным профилем, включая runtime.

## Контракт [экспериментальных клиентов](administrative-clients.md)

* editable отражает mayChangeProfile. Для профиля недостаточно available,
  так как это поле истинно также в Applied. Ошибка чтения status не означает
  DISABLE. Для disable профиль читать не требуется.
* resolve ищет имя только в локальном источнике Store, проверяет однозначность
  UID и имени. Полученная пара не даёт прав на операцию. Изменяющий запрос
  повторно проверяется сервером.
* Начало OTP возвращает вместе с ticket проверенные user и uid, issuer,
  profile и seed_hex. Только для HOTP передаётся counter со значением 0.
  Снимок относится к тому же Flow, который выдал материал. Никаких
  параметров [provisioning](otp-provisioning.md) от клиента begin не принимает.
* Административное создание FIDO требует единственное устройство в локальном
  manifest. remove-key сверяет digest, instance, revision, профиль и authority
  под защитой writer при публикации через MfaFido::remove и CAS хранилища.
  Проверка версии до захвата writer дополняется CAS. В AdminAudit регистрируются
  операция, цель и результат. Последний ключ удаляется только через revoke.

## Регистрация и отказы

* До 16 контекстов в памяти, срок по steady_clock 60 секунд, у FIDO также
  действует внутренний предел провайдера. Ticket образуется из 32 случайных
  байтов, возвращается только при начале. Запись хранит actor, операцию, цель
  и конкретный Flow. Свидетель исходного объекта проверяется под StoreLock.
  Подмена цели или операции через confirm невозможна. Терминальный confirm
  одноразовый. Poll собирает результат FIDO, повторно confirm не запускает.
* Для OTP только ответ начала содержит seed_hex. Для FIDO начало возвращает
  Working, после Pending нужен confirm, затем poll до результата. Касание
  выполняется в ограниченном числом tickets наборе асинхронных работ.
  Отмена запрещает публикацию, устройство может завершать вызов до своего
  deadline. Основной цикл собирает результаты даже при разрыве соединения.
  Закрытие daemon отзывает допуск перед завершением процесса.
* Разрыв между запросами ожидаем. После потери ticket ждать expiry либо
  начать заново после restart. После потери ответа confirm проверить list.
  Pending не переживает restart. [Enrollment Token](enrollment-flow.md)
  сохраняется в форме Grant с verifier. TTL 300–86400 с, default 3600,
  uses 1–5, default 3. При потере ответа выдачи выполнить token-status,
  token-revoke по ID и новый token-issue. Старый секрет получить нельзя.
* list, проверка bootstrap, смена профиля и поиск survivor используют
  [инвентаризацию опубликованных пар](subject-store.md#инвентаризация-после-прерывания-записи).
  После SIGKILL на confirm замены и перезапуска тестового daemon список
  сохранил прежнюю Confirmed. С одними временными кандидатами список пуст,
  ENABLE возвращает BootstrapRequired. Подбор и удаление кандидатов исключены.
* list различает Empty, Grant, Confirmed, ReceiptOnly, NoReceipt, Mismatch,
  Corrupt, Unsafe и Unproven. У доказанной записи есть binding. При Orphan
  путь удаления повторно проверяет отсутствие точной старой пары во всём
  локальном файле и сверяет оба свидетеля под StoreLock. Ошибка чтения,
  дубликат с живой парой и неподтверждённое владение исключают удаление.
  Одинокую квитанцию сохраняем для расследования. Она сама не доказывает,
  какой объект исчез. Незамеченное пересоздание той же пары неразличимо.
  До повторного использования UID и имени требуется отзыв.
* Все доставленные обработчику операции проходят через make_admin_ipc_audit_event
  и security_audit::appendJsonLine. В тестовом корне используется один audit.
  Передаются только проверенные поля, фиксированные категории и peer. Запрет
  подключения ядром происходит до IPC. Асинхронный результат имеет отдельное
  событие. Ошибка записи ответа в аудит отмечается audit_failed, когда ответ
  ещё доступен. Для фонового события после разрыва подтверждение доставки
  отсутствует. Состоявшийся commit сохраняется. Содержимое запроса, сообщения
  исключений, seed, answer, ticket, token, verifier и свидетели не журналируются.

[Поколение, переходы, блокировки и проверка](activation-authority.md)
