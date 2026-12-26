# fic-cli

`fic-cli` - терминальный клиент FIC. Компонент предназначен для управления конфигурацией и немедленного применения политик через демон `fic`.

## Назначение

`fic-cli` не изменяет конфигурационные файлы напрямую. Любая операция, которая меняет значение политики, включает политику, отключает политику или применяет политику, отправляется демону через Unix-сокет.

CLI является тонким клиентом над daemon API. Это значит, что права на изменение `/opt/fic/config` и применение политик остаются у `fic`, а терминальная утилита только формирует команду и отображает ответ.

## Socket-подключение

По умолчанию клиент подключается к:

```text
/run/fic/fic.sock
```

Для разработки и тестов путь можно переопределить переменной окружения:

```bash
FIC_SOCKET_PATH=/tmp/fic.sock fic-cli status
```

`FIC_SOCKET_PATH` задаёт сокет административного API. Команды дерева устройств
используют отдельный endpoint `/run/fic/fic-device.sock`; для разработки он
переопределяется через `FIC_DEVICE_SOCKET_PATH`.

Переменная обрабатывается в общем IPC-клиенте:

```text
fic-common/fic-ipc/include/fic/ipc/FicIpcClient.h
```

## Общий формат работы

Команда CLI преобразуется в JSON-запрос и отправляется демону. Например:

```bash
fic-cli policy set DAC sudo_timeout 10
```

соответствует IPC-запросу:

```json
{"api_version":1,"command":"set_policy_value","module":"DAC","policy":"sudo_timeout","value":"10"}
```

CLI печатает поле `message` из ответа демона. Если демон вернул `ok: false`, процесс завершается с кодом `1`.

## Команды

### version и build-info

Краткая версия продукта и полный идентификатор сборки доступны без соединения
с демоном:

```bash
fic-cli --version     # алиас version
fic-cli --build-info  # алиас build-info
```

### help

Печатает справку по командам.

```bash
fic-cli help
```

### status

Проверяет доступность демона.

```bash
fic-cli status
```

Ожидаемый успешный ответ:

```text
fic daemon is running
```

### shutdown

Запрашивает штатную остановку демона.

```bash
fic-cli shutdown
```

### module list

Печатает имя и тип представления каждого известного демону модуля, например
`DC device`. Неизвестный тип представления считается ошибкой протокола.

```bash
fic-cli module list
```

### device

```text
fic-cli device revision
fic-cli device policy-status
fic-cli device root
fic-cli device get <id>
fic-cli device children <parent-id> [--all|--history|all|history]
fic-cli device set <id> <blocked|allowed|permanent|ignored>
fic-cli device ignore-hierarchy <id> <true|false|1|0|yes|no|on|off>
fic-cli device children-control <id> <allow|deny|inherit>
fic-cli device reset <id>
fic-cli device check-permanent
```

Команда `revision` показывает логическую ревизию дерева устройств.
Любой из указанных режимов `children` включает отключённые устройства.
Все команды `device` используют отдельный сокет устройств.

### policy list

Для MFA v2 в Debian 13 строка `IDENTITY_ACCESS:PAM:mfa_required` содержит
рекомендации `recommended=MODULE:policy`. Эти политики не включаются автоматически.

Печатает список политик для модуля или всех модулей. Без аргумента показывает все модули.

```bash
fic-cli policy list all
```

```bash
fic-cli policy list DAC
```

Формат вывода одной политики:

```text
module:submodule:policy ENABLE
```

или:

```text
module:submodule:policy DISABLE
```

### policy set

Устанавливает значение политики.

```bash
fic-cli policy set <module> <policy> <value>
```

Пример:

```bash
fic-cli policy set DAC sudo_timeout 10
```

Команда отправляет демону `set_policy_value`. После успешного изменения демон перечитывает конфигурацию.

### policy enable

Включает политику.

```bash
fic-cli policy enable <module> <policy>
```

Пример:

```bash
fic-cli policy enable DAC sudo_timeout
```

Команда отправляет демону `enable_policy`.

### policy disable

Отключает политику.

```bash
fic-cli policy disable <module> <policy>
```

Пример:

```bash
fic-cli policy disable DAC sudo_timeout
```

Команда отправляет демону `disable_policy`.

### Чтение состояния и ограничений политики

```text
fic-cli policy isenable <module> <policy>
fic-cli policy isdisable <module> <policy>
fic-cli policy value <module> <policy>
fic-cli policy info restriction <module> <policy>
```

### policy severity <module> <policy>

Печатает критичность нарушения для политики.

```bash
fic-cli policy severity DAC sudo_timeout
```

Команда отправляет демону `policy_list` и извлекает поле
`violation_severity` из дескриптора политики.

### policy severity set <module> <policy> <severity>

Устанавливает критичность нарушения для политики.

```bash
fic-cli policy severity set DAC sudo_timeout HARD
```

Команда отправляет демону `set_policy_violation_severity`. Допустимые
значения: `NONE`, `SOFT`, `STANDARD`, `HARD`, `ISOLATE` или те же значения целиком в нижнем регистре. После
успешного изменения демон перечитывает конфигурацию, но не запускает
применение политик.

### policy apply all

Немедленно применяет все включенные политики.

```bash
fic-cli policy apply all
```

Команда отправляет демону `apply_all`.

### policy apply <module> all

Немедленно применяет все включенные политики одного модуля.

```bash
fic-cli policy apply DAC all
```

Команда отправляет демону `apply_module`.

### policy apply <module> <policy>

Немедленно применяет одну политику.

```bash
fic-cli policy apply DAC sudo_timeout
```

Команда отправляет демону `apply_policy`.

После общей сводки CLI печатает результат каждой политики и вложенные
диагностические записи с временем, уровнем и категорией. В ответ попадают
только записи, прошедшие настроенный в FIC уровень логирования. Если демон
ограничил объем диагностик, CLI выводит `... diagnostics truncated`.

### hash calc

Пересчитывает hash для указанного пути.

```bash
fic-cli hash calc /usr/bin/sudo
```

Команда отправляет демону `calc_hash`.

### Инциденты

```text
fic-cli incident status
fic-cli incident raise <soft|standard|hard|isolate>
fic-cli incident clear
```

### Подготовка к удалению и откат

```text
fic-cli prepare-uninstall
fic-cli policy rollback all
```

Первая команда переводит daemon в режим подготовки к удалению. Вторая
освобождает ресурсы под управлением политик согласно журналу.
Порядок действий описан в [документации жизненного цикла пакета](../docs/package-lifecycle.md).

## Bash completion

Файл completion устанавливается из:

```text
fic/src/resources/completion/fic
```

В пакетах он устанавливается в `/usr/share/bash-completion/completions/fic-cli`.
Подсказки модулей, политик и пользователей MFA запрашиваются через команды
чтения. При недоступном демоне остаются статические подсказки.

## Сборка

Из корня проекта:

```bash
cmake -S . -B build-check
cmake --build build-check --target fic-cli
```

Отдельная сборка компонента:

```bash
cmake -S fic-cli -B build-fic-cli
cmake --build build-fic-cli
```

## Зависимости

Компонент использует:

- C++17;
- SQLite3 и OpenSSL, потому что CLI линкуется с общей логикой FIC;
- nlohmann/json;
- POSIX Unix-сокеты.

## Типовой сценарий

1. Запустить демон:

```bash
fic --socket /tmp/fic.sock --interval 60
```

2. Проверить доступность:

```bash
FIC_SOCKET_PATH=/tmp/fic.sock fic-cli status
```

3. Изменить значение политики:

```bash
FIC_SOCKET_PATH=/tmp/fic.sock fic-cli policy set DAC sudo_timeout 10
```

4. Включить политику:

```bash
FIC_SOCKET_PATH=/tmp/fic.sock fic-cli policy enable DAC sudo_timeout
```

5. Применить политику немедленно:

```bash
FIC_SOCKET_PATH=/tmp/fic.sock fic-cli policy apply DAC sudo_timeout
```

## Важные правила разработки

- CLI не должен писать в `/opt/fic/config` напрямую.
- Новая CLI-команда должна быть тонкой оберткой над IPC-командой демона.
- Если для новой операции требуется изменение конфигурации, сначала нужно добавить команду в `fic`, затем вызвать ее из `fic-cli`.
- Ошибки демона должны проходить до пользователя без потери текста `message`.

## MFA на Debian 13

```text
fic-cli mfa status
fic-cli mfa list
fic-cli mfa create <local-user>
fic-cli mfa replace <local-user>
fic-cli mfa remove <registered-user>
```

Для создания и замены нужен приватный терминал. `create` предназначен для
локальной записи без регистрации. `replace` требует существующую регистрацию
локальной записи. `remove` также принимает регистрации удалённых пользователей
(`orphan`). Список `mfa list` выводит имя, `local` или `orphan` и состояние
`absent`, `confirmed`, `unmanaged` или `invalid`. Поля разделены табуляцией.
Перед включением подготовьте администраторов. См. [инструкцию](../docs/mfa-administration.md).

### MFA v2 на Debian 13

После `fic-cli mfa enable` статус `Applied` подтверждает MFA для новых
аутентификаций. Открытые сеансы и уже начатые попытки могут использовать
прежние правила. Для их завершения рекомендуется перезагрузка.
[Граница гарантий и снятие защиты](../docs/mfa-v2/production-stage11.md#live-115b).

В штатном пакете Debian 13 `fic-cli` использует административный
API MFA v2 на штатном сокете. На остальных платформах сохраняются
приведённые выше команды в пределах их прежней доступности.

| Команда | Операция |
|---|---|
| `mfa status`, `mfa profile` | Фактическое состояние и глобальный профиль |
| `mfa profile TOTP\|HOTP\|FIDO [опции]` | Изменение глобального профиля |
| `mfa list [USER]` | Регистрации и состояние записи |
| `mfa create USER`, `mfa replace USER [KEY]` | Регистрация или замена по глобальному профилю |
| `mfa add-key USER`, `mfa remove-key USER KEY` | Управление вторым FIDO credential |
| `mfa revoke USER`, `mfa retire-orphan USER` | Отзыв и удаление доказанного orphan |
| `mfa token issue USER [--ttl SEC] [--uses N]` | Однократный показ Enrollment Token |
| `mfa token status USER`, `mfa token revoke USER ID` | Состояние и отзыв Enrollment Grant |
| `mfa enable`, `mfa disable` | Применение и снятие защиты |
| `policy apply IDENTITY_ACCESS mfa_required` | Повторное применение сохранённой политики |
| `mfa grace MINUTES` | Сохранение и применение параметра Grace |

`fic-cli mfa help` выводит параметры OTP-профиля. Регистрацию подтверждают
в приватном терминале. Пустой ответ отменяет ожидающий ввод OTP. QR, ключ
ручного ввода и Enrollment Token отображаются в приватном терминале.
Повторная мутация после неоднозначного результата требует нового явного
запроса администратора.
