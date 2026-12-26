# Incident Response и проверенная активация SSH

## Наблюдения на Debian 13

Изолированная KVM использовала штатные DEB предыдущего этапа и системный
libnss-systemd. Проверялся штатный административный переход OFF/PASSIVE →
ACTIVE и возврат в PASSIVE. Перед переходом `ssh_use_pam=yes` был применён.
В серии с MFA до перехода создан реальный SSH-сеанс Ed25519 + HOTP.

| Сценарий | До ACTIVE | После отказа ACTIVE | После возврата в PASSIVE |
|---|---|---|---|
| Без MFA | SSH PID 1713, Ready, Released | SSH остановлен, Degraded, Released | SSH PID 1845, Ready, Released |
| С MFA | SSH PID 2418, Ready, Applied, generation 2 | SSH остановлен, Degraded, RecoveryRequired, владелец сохранён | SSH PID 2940, Ready, RecoveryRequired, generation 2 и владелец сохранены |

В обоих сценариях ошибка указывает на обязательное применение
`ssh_use_pam`. Лог `/tmp/fic-115d3b/native.log`. Ready после выхода
в PASSIVE описывает состояние Incident Response. Сам по себе он
не подтверждает восстановление MFA.

## Границы существующих доказательств

1. **P1.1 воспроизводится без MFA.** `runGuardedModeMutation` закрывает
   новые подключения остановкой listener до записи ACTIVE. `SshAccessContainmentBackend` восстанавливает
   только службы, остановку которых он взял во владение.
   `recomputeAccessReadiness` запускает policy graph для нового ACTIVE.
   Обязательный `ssh_use_pam` снова входит в verified apply, где
   `serviceAdmission()` требует работающий Debian SSH даже при
   идемпотентной конфигурации. Это происходит до проверки Incident PAM bridge.
2. **P1.2 подтверждён по исходникам.** Bridge проверяет
   `PAMServiceName=sshd`. Полная проверка альтернативы требует
   владельца нужной generation и привязки effective configuration
   соответствующего маршрута к `fic-sshd-mfa`. Debian 13 уже включает
   сервис в `controlledServices`. `verifySshMfaTopology` проверяет
   установленный или проектируемый сервис через
   `proveRequiredService()` / `proveProjectedSshMfaService()`.
   Проверка доказывает доверенность источников и обязательное достижение
   `pam_fic_access.so`, а также исключает сброс его отказа следующим правилом.
   Текущий ACTIVE bridge эту ветвь не использует.
3. **P1.3 подтверждён нативно.** Штатное восстановление owned unit создаёт
   новый listener. `recheckExperimentalMfaReceipt()` проверяет MainPID,
   InvocationID, слушающие сокеты и идентичность входных данных.
   Прежний receipt правильно отвергается. Возврат в PASSIVE через
   `sshGuard.restore()` не переиздаёт его. Сохранённые регистрации
   и generation относятся к прежней активации, которая ждёт
   подтверждения работающего SSH. В отдельном прогоне штатный
   `fic-cli mfa enable` в PASSIVE заново подтвердил SSH, вернул Applied
   при generation 2 и сохранил регистрацию. Реальный вход Ed25519 + HOTP
   после reapply прошёл. Лог `/tmp/fic-115d3b/reapply.log`.

`sshd -t` проверяет конфигурацию и ключи. `sshd -T -C` позволяет проверить
эффективные правила ветви Match без listener. OpenSSH передаёт выбранное
`PAMServiceName` в `pam_start()`. Linux-PAM продолжает обработку после
ошибки required с учётом итогового управления стеком. У systemd новая
активация службы получает новую идентичность вызова. Сверены исходники
Debian OpenSSH 10.0p1, Linux-PAM 1.7.0 и systemd 257.
[sshd(8)](https://manpages.debian.org/trixie/openssh-server/sshd.8.en.html)
[sshd_config(5)](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)
[pam.conf(5)](https://manpages.debian.org/trixie/libpam-runtime/pam.conf.5.en.html)
[systemd.exec(5)](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html)

## Варианты продолжения

| Вариант | Что даёт | Что ещё необходимо доказать |
|---|---|---|
| A. Повторно использовать уже подтверждённый UsePAM | Устраняет лишний apply на здоровом исходном listener, если есть действующий verified proof и необходимая зависимость включена | Не покрывает случай необходимой записи, остановку по инциденту и повторное связывание MFA с новым listener |
| B. Подготовить SSH до остановки и подтвердить после восстановления | Сохраняет остановку и позволяет разделить конфигурационное и runtime доказательства | Один согласованный протокол для preflight, ownership остановки, восстановления под Applying, проверки обоих PAM-сервисов и durable публикации нового receipt перед Ready |
| C. Публиковать при остановленном SSH | Может подготовить сохранённое состояние, если остановкой владеет Incident Response | Нужен контракт прерванной публикации и проверенного запуска. Само состояние на диске не подтверждает Applied и Ready |

Для полной задачи требуется вариант B, где A допустим как отсутствие
изменений в частном случае. Доказательство до остановки нужно привязать
к конфигурации и владельцу, а после запуска заново создать runtime receipt
через verified adapter и существующий MutationJournal. `applyRelatedPolicy()`
требует Applied перед записью. После остановки этот вход закрыт.
`rebindSshMfaPublication()` сохраняет результат уже проведённой verified
activation и не заменяет её. Нужен отдельный согласованный порядок
использования существующих операций при восстановлении, включая отказ
после запуска и до публикации receipt. Сейчас
`activateBlocked()` вызывает восстановление, а затем проверяет службу.
Для совместной транзакции необходимо явно сохранить семантику
повторной блокировки при отказе после восстановления, включая сбой
записи receipt. Штатный reapply в PASSIVE подтверждает возможность
переиспользовать verified activation, но не закрывает эту транзакцию
в ACTIVE. Запуск произвольно остановленной
службы для получения proof в этот порядок не входит.

Только замена имени PAM-сервиса либо пропуск повторного apply не устраняют
все три конфликта. Production-код сохранён. Положительные тесты штатного
ACTIVE, обе цепочки self-enrollment, автоматическое восстановление receipt
при containment, reboot и DISABLE в ACTIVE остаются открытыми.


## Проверки

Целевые цели CMake собраны. Восемь CTest Incident Access Gate, PAM,
Incident Response, SSH runtime и verified activation, MFA admin и flow
прошли. Первый запуск MutationJournal с root не воспроизвёл ошибку
записи при отключённых правах. Повтор с обычным UID прошёл. Журналы
`ctest.log` и `journal.log` находятся в `/tmp/fic-115d3b/`.
На момент проверки все семь jobs CI №468 выполнялись.
[CI №468](https://github.com/RevoltStar/FIC/actions/runs/52003919961)
