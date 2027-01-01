# Ubuntu 26.04 — локальная SSH MFA v2 и socket activation

**12.1C — DONE, 36/36 PASS в экспериментальном профиле.**

База `72e215bc07f6a947321d63959494478608ec3319`. CI №487 для базы завершился
успешно. [GitHub Actions](https://github.com/RevoltStar/FIC/actions/runs/52960939544)

## Контракт

Экспериментальная сборка добавляет к прежней System Authority локальные
маршруты SSH. `SshMfaPolicy` готовит и снимает управляемый блок и PAM-проекцию
через MutationJournal. `SshVerifiedActivationAdapter`, input closure и
`UbuntuSshSocketFlow` проверяют конфигурацию, закрытые PAM sources и module
roots, кандидата, systemd unit и listeners. В Ubuntu receipt включает
снимок `ssh.socket`, fingerprint штатного генератора и kernel inodes
слушающих сокетов. Проверяется наследование этих FD действующим sshd.
Receipt также остаётся привязан к PID и invocation службы. Если отдельный
рестарт sshd меняет invocation, требуется verified reapply.

Фактор обслуживает прежний двухстадийный SSH PAM worker, использующий те же
профиль, регистрацию и durable-защиту от replay, что и TTY. Поддержка
Ubuntu ограничена локальным NSS, прежним контрактом Enrollment Grant и
провайдерами OTP для SSH. Профиль Debian 13 продолжает использовать прежнее
доказательство runtime без Ubuntu socket receipt. Штатный флаг сборки OFF.

OpenSSH 10.2 создаёт новый PAM handle перед keyboard-interactive, поэтому
данные первого `pam_set_data()` недоступны на стадии OTP. Это подтверждено
нативным отказом `password-binding` после partial password success. В Ubuntu
проверенное состояние парольной стадии теперь наследуется непосредственно
из monitor того же соединения. Одноразовый анонимный `eventfd` исключает
повторное потребление при fork. OTP worker по-прежнему требует доказательство
успешного пароля от OpenSSH и совпадение UID, имени, NSS witness, generation и
обоих графов. Регистрационные секреты через этот механизм не передаются.
[OpenSSH 10.2p1 auth-pam.c](https://github.com/openssh/openssh-portable/blob/V_10_2_P1/auth-pam.c)

`Authsucc` остаётся несовместим с SSH MFA по принятому контракту. Сброс
счётчика до OTP или до полного успеха PAM нарушает этот контракт.
Альтернативы и их ограничения зафиксированы в [11.5D.4](production-stage11.md#ограничение-authsucc-115d4).

## Стенд и штатный OpenSSH

Ubuntu Minimal Cloud amd64, ядро `7.0.0-48-generic`, OpenSSH
`1:10.2p1-2ubuntu3.8`, systemd `259.9-0ubuntu0.1`, Linux-PAM
`1.7.0-5ubuntu3.2`, wtmpdb `0.75.0-5ubuntu1`, polkit `127-2ubuntu1.1`.
Использовался временный overlay с независимой serial-консолью
и закрытой сетью QEMU. В штатном профиле `ssh.socket` доставляет два TCP
listener на порт 22 в `ssh.service` с `Accept=no` и `KillMode=process`.
Служба отключена как самостоятельная startup unit, включён штатный socket.
В baseline-пробе `passwd`, `group` и `shadow` использовали только `files`.
Штатный PAM service равен `sshd`. Для теста парольного входа в облачном
образе явно выбран `PasswordAuthentication yes` в его административном fragment.

Runner `tests/integration/mfa-v2/system/ubuntu-2604/run.sh` принимает образ,
staging экспериментальной сборки, каталог штатных зависимостей Ubuntu с
именами `<package>.deb`, режим и путь к журналу. Базовый образ и
подготовка staging описаны в [12.1B](ubuntu-2604-stage12-1b.md).
`C` проверяет OTP, SSH, PAM enrollment с независимым разбором QR и lifecycle.
`C-pam` проверяет совместные PAM-политики и фактический tally.
`C-recovery` выделяет сценарии административной остановки, раннего отказа
публикации и reboot. `C-partial` проверяет восстановление после публикации
SSH-ресурсов при отказе публикации System PAM.
`C-nss` проверяет штатный NSS и отказ при drift. `C-fido` принимает `FIC_UBUNTU_TEST_VIRTUAL_FIDO` и
`FIC_UBUNTU_TEST_USBIP`, собранный эмулятор из закреплённой ревизии и
штатный Ubuntu `usbip`, соответствующий ядру гостя.
[Подготовка эмулятора](../../tests/integration/mfa-v2/fido/README.md)

## Матрица

| ID | Проверка | Статус и доказательство |
|---|---|---|
| C01 | Штатный SSH без MFA | PASS. Пароль и Ed25519 открывают реальные сеансы |
| C02 | Socket activation | PASS. Обычное SSH-подключение переводит `ssh.service` из inactive в active |
| C03 | Пароль + TOTP | PASS |
| C04 | Пароль + HOTP | PASS |
| C05 | Ed25519 + TOTP | PASS |
| C06 | Ed25519 + HOTP | PASS |
| C07 | Обязательность факторов | PASS. Неверный пароль, отсутствие второго фактора и replay отклонены |
| C08 | Нет регистрации | PASS. SSH отклонил незарегистрированного пользователя |
| C09 | Self-enrollment с паролем | PASS. Независимый разбор QR, подтверждение и сеанс в одном соединении |
| C10 | Self-enrollment с Ed25519 | PASS. Такой же сценарий для ключа |
| C11 | Жизненный цикл Grant | PASS. Нативно отмена сохраняет остаток Grant, успешная регистрация закрывает Grant. Границы TTL проверены в `mfa_flow_tests` |
| C12 | Replay между маршрутами | PASS. HOTP, использованный в SSH, отклонён в TTY. Следующий код принят |
| C13 | Rate limit | PASS. Неиспользованный HOTP отклонён после накопления отказов и restart daemon |
| C14 | PreauthRequired | PASS. Пароль и Ed25519 с HOTP, Quality и History. Проверены tally, блокировка и сброс после MFA |
| C15 | PreauthRequisite | PASS. Пароль и Ed25519 с HOTP, Quality и History. Проверены те же переходы tally и блокировка |
| C16 | Отказ совместной активации SSH MFA и Authsucc | PASS (ожидаемый отказ). На Ubuntu получен `MfaAuthsucc`, SSH MFA PAM-проекция не создана, действующая PAM-конфигурация сохранена. Это соответствует контракту Debian 13, принятому в 11.5D.4 |
| C17 | Изменение faillock | PASS. Изменение `deny`, `fail_interval` и `unlock_time` сохраняет `Applied` и generation |
| C18 | Quality и History | PASS. Оба SSH-маршрута работают после смены пароля. Слабый пароль и повтор пароля отклоняются |
| C19 | PTY и non-PTY accounting | PASS. В Ubuntu совпадает учёт штатных и MFA-сеансов в wtmpdb с учётом имени PAM service |
| C20 | ENABLE | PASS. Проверенная публикация запускает SSH через штатный socket |
| C21 | Reapply | PASS. Generation сохраняется |
| C22 | Обычная SSH-политика | PASS. Apply и RELEASE `ssh_max_auth_tries` сохраняют общую Authority |
| C23 | Restart SSH | PASS. Штатный socket остаётся активным. Verified reapply утверждает новую invocation, OTP снова работает |
| C24 | Restart `fic.service` | PASS. Общая Authority и записи MFA сохранены |
| C25 | Автоматическое восстановление после reboot | PASS. Штатный запуск `fic.service` и `ssh.socket`, `Applied`, прежняя generation и запись регистрации. Реальный SSH с HOTP без ручного ENABLE или reapply |
| C26 | Неподтверждённая конфигурация | PASS. Нештатный socket drop-in и `passwd: files sss` дают `RecoveryRequired`. После восстановления reapply возвращает `Applied`. Локальные `files` и `files systemd` прошли SSH с HOTP |
| C27 | Отказ публикации | PASS. После раннего отказа и после публикации SSH-ресурсов проверен штатный reapply. При позднем отказе сохранены владельцы и generation, оба маршрута восстановлены, DISABLE снял проекцию и сохранил регистрации |
| C28 | DISABLE | PASS. SSH-вход без OTP восстановлен, регистрации и исходный SSH config сохранены |
| C29 | Повторный ENABLE | PASS. Новая generation после DISABLE |
| C30 | Существующий SSH-сеанс | PASS. Стоковый сеанс пережил verified публикацию MFA |
| C31 | Административная остановка | PASS. Оба остановленных SSH units остались неактивны при отказе ENABLE |
| C32 | Ubuntu без OpenSSH | PASS. `B17-review` с TTY, sudo/su и polkit на HOTP/TOTP |
| C33 | SSH и polkit | PASS. `pkexec` через `pkttyagent` при общей System/SSH Authority |
| C34 | Глобальный FIDO | PASS. Виртуальный CTAP2 с подтверждёнными регистрациями работает в TTY. Оба локальных SSH-маршрута отклоняются при MFA и штатный SSH восстановлен после DISABLE |
| C35 | Debian 13 | PASS. Сборка, 5 CTest, нативные password/Ed25519 с HOTP и отказ неверного OTP. В пакетном стенде использован пересобранный основной DEB с сохранённой обвязкой версии `1.0.6~alpha` |
| C36 | Экспериментальная сборка | PASS локально. Штатная сборка и staged payload OFF проходят, release с ON отвергнут. Обновлённый hosted CI job ожидает запуска |

## Регрессии и границы

Первый совместный прогон выявил ограничение инвентаря 12.1A на SSH,
потерю данных PAM между стадиями OpenSSH 10.2, неполное доказательство
scope при изменении faillock и Debian-only gate в rollback обычной
SSH-политики. Исправления переиспользуют существующие Authority, SSH
input closure, MutationJournal и verified activation. Остановленный
администратором SSH по-прежнему не запускается для ENABLE.

Независимые прогоны показали штатный fail-closed при mount event во время
завершения гостевых сеансов. Native fixture перед следующей публикацией
ждёт, когда logind удалит runtime directories собственных тестовых UID.
Захват и обработка mount events в production не изменялись. Другой
целенаправленный отказ, уже после публикации управляемых PAM-файлов,
оставил подготовленное владение и `RecoveryRequired`, как предусмотрено
контрактом. C27 подтверждает штатный retry для отказа до установки
первого управляемого файла.

На Ubuntu прошли 11 целевых CTest, 2 root-only SKIP. На Debian прошли
5 целевых CTest, включая MutationJournal. Прошли проверка обычного Ubuntu
payload, статическая PAM упаковка и `git diff --check`. Полная совместная
приёмка Incident Response и prelogin остаётся этапом 12.1H.

Журналы и SHA256 находятся в `/var/tmp/fic-121c/`. Основной OTP-прогон
`native-r9.log` содержит C01–C33 в пределах его сценариев. Дополнительные
`native-pam-final.log`, `native-recovery.log`, `native-local.log`,
`native-fido.log` и `native-nss.log` закрывают совместные политики, ранний
отказ публикации, reboot, System-only, виртуальный CTAP2 и локальные NSS
профили. Нативная SSH-регрессия Debian находится в `debian-native-r3.log`.

Для 12.1D потребуется отдельное доказательство mixed NSS и границы
идентичности между парольной и интерактивной фазами Ubuntu OpenSSH 10.2,
после чего следует проверять LDAP/SSSD и outage в собственном стенде.

## Follow-up к `9989f4c2`

Для целевых прогонов переиспользован Ubuntu Minimal Cloud от 2026-12-15
и экспериментальный payload 12.1C. SHA256 образа и четырёх затронутых
бинарных файлов совпали с предыдущими доказательствами.

- **P2 / C25.** `C-recovery` после нового boot ID ждёт только штатного
  старта `fic.service`, готовности `ssh.socket` и состояния `Applied`.
  До реального SSH-входа вызовов ENABLE или reapply нет. Сохранились
  generation и байты регистрации. Обычный reapply остаётся отдельной
  проверкой C21 в режиме `C`.
- **P3.1 / C27.** В режиме `C-partial` флаг immutable на штатном
  `/etc/pam.d/login` блокировал System PAM rename после публикации SSH.
  Authority осталась `Partial`. Journal сохранил проверенное владение
  SSH в `applied` с durable receipts на конфигурацию и два PAM-файла
  и System owner в `prepared`. Свежие password и Ed25519 входы были
  отклонены. После снятия флага штатный reapply сохранил обоих владельцев
  и generation. Оба HOTP-маршрута прошли, а DISABLE восстановил штатные
  входы и сохранил записи MFA. Проверенное промежуточное состояние
  `Partial` отличается от ранее задокументированного `RecoveryRequired`
  при незавершённой публикации самого SSH-владельца.
- **P3.2 / C14–C15, C17.** Для каждой из двух стратегий `C-pam` читает
  валидные записи `faillock --user` после каждой попытки. Ошибочный
  Unix-пароль начисляет одну запись. Неразрешённый Ed25519-ключ и неверный
  HOTP после каждого первичного фактора сохраняют ранее начисленный tally.
  Полный успешный вход сбрасывает tally на обоих маршрутах. При `deny=4`
  оба маршрута отклоняются до OTP и сохраняют tally. После штатного
  `faillock --reset` оба входа восстанавливаются. Штатные writers
  применяют `deny=4`, `fail_interval=120` и `unlock_time=180` при
  неизменной generation. Длительности таймеров отдельно не измерялись.
  Семантика совпадает с [контрактом SSH на Debian 13](ssh-mfa-stage9.md).

Production-код в follow-up сохраняется в ревизии `9989f4c2`. Прошли
целевые CTest для activation state, зависимости SSH MFA и verified
activation, а также синтаксические проверки runner и `git diff --check`.
Журналы находятся в `/var/tmp/fic-121c-followup/`: `C-recovery.log`,
`C-partial.log`, `C-pam-final.log` и `ctest.log`.

## Оставшиеся ограничения

- Совместная активация SSH MFA и `authsucc` отклоняется. Для SSH MFA
  поддерживаются `preauth_required` и `preauth_requisite`.
- Mixed SSSD и доменные маршруты отложены до 12.1D. Поддерживаются
  локальные NSS-профили `files` и `files systemd`.
- Поддержка SSH ограничена проверяемой штатной конфигурацией `ssh.socket`,
  `ssh.service` и генератора Ubuntu. Произвольные unit overrides,
  альтернативные службы, нестандартные SSH-конфигурации и listeners
  вне проверяемого контракта отклоняются.
- Локальный SSH с глобальным FIDO отклоняется. Профиль Ubuntu остаётся
  экспериментальным и выключен в штатной сборке.
