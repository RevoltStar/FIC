# FIC: диаграммы работы проекта

Документ описывает текущую архитектуру по коду `fic`, `fic-cli`, `fic-gui` и `fic-dick`.
Диаграммы написаны в Mermaid и должны отображаться в GitHub, GitLab, Obsidian и многих IDE.

## 1. Общая архитектура

```mermaid
flowchart LR
    admin[Администратор] --> cli[fic-cli]
    admin --> gui[fic-gui]

    cli -->|policy/lock/log JSON| sock["/run/fic/fic.sock"]
    gui -->|policy/lock/log JSON| sock
    sock --> daemon[fic daemon]

    cli -->|device JSON| deviceSock["/run/fic/fic-device.sock"]
    gui -->|device JSON| deviceSock
    deviceSock --> deviceDaemon["fic-dick --daemon"]

    daemon -->|читает и меняет| config["/opt/fic/config"]
    defaults["/opt/fic/share/default-config"] -->|ensure-config, только отсутствующие| config
    daemon -->|применяет политики| os[Linux OS]
    daemon -->|пишет| logs["/opt/fic/log"]
    daemon -->|читает и меняет| lockstatus["/opt/fic/lockstatus"]
    deviceDaemon -->|читает и меняет| db[(devices.db)]
    deviceDaemon -->|компилирует desired policy| rules[99-fic-devices.rules]

    udev[udev events] --> rules
    rules -->|ALLOW / DENY| deviceEnforce[fic-dick enforce / sysfs]
    rules --> dickUdev[fic-dick udev]
    systemd[systemd service] --> dickStatic[fic-dick cpu_board_memory]
    dickUdev -->|пересылает событие| deviceDaemon
    dickStatic -->|CPU, board, memory| db

    deviceDaemon -->|permanent violation| daemon
    deviceEnforce --> os
    gui -->|логи текущей загрузки| daemon
```

Главная идея проекта: демон `fic` владеет изменением общей конфигурации политик и применением обычных системных политик к ОС. `fic-dick --daemon` владеет деревом устройств, desired policy в `devices.db`, компиляцией active udev rules, initial reconciliation и runtime udev-ingestion. Hotplug ALLOW/DENY определяется generated rules до обращения к daemon/SQLite. `fic-cli` и `fic-gui` являются клиентами административных IPC API: `/run/fic/fic.sock` для общих политик и `/run/fic/fic-device.sock` для дерева устройств. Runtime udev-события после enforcement поступают в отдельный локальный endpoint `/run/fic/fic-device-events.sock`.

Категорийные политики DC (`block_usb_storage`,
`block_printers_scanners`, `block_optical_drives`) имеют фиксированное значение
`true`. Их действие определяется только статусом политики:
`ENABLE` включает блокировку категории, `DISABLE` выключает ее.
Ручные изменения правил устройства через device API меняют желаемое состояние
дерева. Правило, которое сделало бы уже подключенное динамическое устройство
эффективным `blocked`, отклоняется до записи (см. `docs/device-control.md`), и
устройство должно быть предварительно извлечено. Правило, которое делает
запрещённым присутствующее статическое оборудование, сохраняется и передаётся
основному daemon'у как инцидент.

Общая IPC-логика вынесена в библиотеку `fic-common/fic-ipc`; она содержит клиентский
код Unix socket/JSON-протокола и общие helpers ответа. Клиенты и демон
используют ее как публичную границу IPC вместо прямого include из `fic/src`.

Низкоуровневые общие утилиты вынесены в `fic-common/fic-core`: обработчики
конфигурационных файлов, логирование, локализация, запуск процессов, блокировки
и проверка хэшей команд. Внутренний код использует публичные заголовки
`<fic/core/...>` напрямую.

Работа с SQLite-базой устройств вынесена в библиотеку `fic-common/fic-device-db`.
`fic-dick` использует общий слой доступа к `devices.db`; демон `fic` не обслуживает
дерево устройств и не открывает эту БД в runtime.

Базовая модель политик вынесена в `fic-common/fic-policy`: `Policy`,
`PolicyApplyResult` и типы значений `PolicyTypeValue`. Конкретные политики
модулей остаются в `fic/src/modules`; общий policy API подключается через
`<fic/policy/...>`.

Доступ к daemon API намеренно задается правами Unix-сокета. Члены системной
группы `fic` считаются полными администраторами FIC и на текущем этапе имеют
полный доступ ко всем командам API демона. Это осознанное решение: обычных
пользователей не следует добавлять в группу `fic`.

## 2. Компоненты и зоны ответственности

```mermaid
flowchart TB
    subgraph Clients[Клиенты]
        cli["fic-cli<br/>terminal UI"]
        gui["fic-gui<br/>Qt Widgets UI"]
    end

    subgraph Daemon[fic]
        ipcServer[Unix socket server]
        requestRouter[handle_request]
        policyRegistry["initPolicyRegistry<br/>module -> ModuleView + submodules -> policies"]
        policyOps[set / enable / disable / apply]
        logApi[boot_id / log_records]
        lockApi[lock / unlock / lockstatus]
    end

    subgraph DeviceDaemon["fic-dick --daemon"]
        deviceIpc[Unix socket server<br/>/run/fic/fic-device.sock]
        eventIpc[Unix datagram ingress<br/>/run/fic/fic-device-events.sock]
        reconcile[initial/full reconciliation<br/>udev/sysfs inventory]
        eventQueue[bounded event queue<br/>coalescing + overflow dirty flag]
        deviceApi[device_tree_revision / device_tree_snapshot / device_get / device_children / device_attributes]
        deviceCompiler[DevicePolicyCompiler]
        deviceActivator[atomic rules activation]
        devicePolicy[effective policy diagnostics / PERMANENT]
    end

    subgraph CoreStorage[Состояние системы]
        defaults["/opt/fic/share/default-config<br/>package-owned defaults"]
        config["/opt/fic/config"]
        modules[AUDIT, IDENTITY_ACCESS, DAC, DC, SYSCTL, OSS, NET, FIREWALL, GLOBAL]
        logs["/opt/fic/log/&lt;boot_id&gt;/&lt;category&gt;/*.txt"]
        db["/opt/fic/db/devices.db"]
        lockstatus["/opt/fic/lockstatus"]
    end

    subgraph Collectors[fic-dick]
        udevMode[udev mode]
        staticMode[cpu_board_memory mode]
        collectors[USB / block / PCI / UDEV / CPU / Board / Memory collectors]
    end

    cli --> ipcServer
    gui --> ipcServer
    cli --> deviceIpc
    gui --> deviceIpc
    ipcServer --> requestRouter
    requestRouter --> policyMap
    requestRouter --> policyOps
    requestRouter --> logApi
    requestRouter --> lockApi
    deviceIpc --> deviceApi
    eventIpc --> eventQueue
    reconcile --> eventQueue
    eventQueue --> devicePolicy
    deviceIpc --> devicePolicy
    deviceApi --> deviceCompiler
    deviceCompiler --> deviceActivator

    policyMap --> modules
    policyOps --> config
    policyOps --> modules
    logApi --> logs
    deviceApi --> db
    devicePolicy --> db
    deviceCompiler --> db
    lockApi --> lockstatus
    devicePolicy --> lockApi

    udevMode --> deviceIpc
    staticMode --> collectors
    collectors --> db
```

### Структура исходного кода

Верхнеуровневые каталоги соответствуют процессам и reusable libraries:
`fic`, `fic-cli`, `fic-gui`, `fic-dick`, `fic-session-agent` и
`fic-common`. Внутри них действует предметная, а не технически-плоская
группировка:

- `fic-common/fic-core` остаётся одной библиотекой, но разделён на
  `config`, `fs`, `process`, `runtime`, `integrity`, `logging`, `i18n` и
  `notification`;
- daemon разделяет lifecycle (`daemon`), execution/registry (`policy`),
  platform/session/trust и feature-first `modules`; искусственный каталог
  `submodules` в source layout не используется;
- runtime-installed файлы daemon находятся в `fic/src/resources`;
- GUI организован как `app`, `shared` и feature-first области `policies`,
  `devices`, `logs`;
- device-control daemon разделён на `daemon`, `device`, `policy`,
  `enforcement` и `collectors`;
- `tests` зеркалирует production domains, а runtime и packaging сценарии
  находятся в `tests/integration`.

## 3. Жизненный цикл демона `fic`

```mermaid
flowchart TD
    build[CMake FIC_TARGET_PLATFORM] --> compiled[Compile-time PlatformProfile]
    start([fic start]) --> profile[Создать и проверить PlatformProfile]
    compiled --> profile
    profile --> executableRegistry[Typed executable registry]
    executableRegistry --> resolver[PlatformExecutableResolver]
    activeSudo[/Ubuntu 26.04 active sudo provider/] --> resolver
    resolver --> tools[sshd / systemctl / loginctl / visudo / nft]
    profile --> sshProfile[SSH config / units]
    profile --> sudoProfile[sudoers configs]
    profile --> pamProfile[PAM roots / services / option files]
    profile --> dmProfile[SDDM / LightDM / GDM configs]
    profile --> dacProfile[DAC file and command rules]
    profile --> osRelease[Проверить /etc/os-release]
    osRelease -->|несовместим| incompatible([exit with error])
    osRelease -->|совместим| locale[Инициализация локали]
    locale --> initMap[initPolicyRegistry]
    compiled --> initMap
    initMap -->|ошибка| initFatal([exit with error])
    initMap -->|успех| socketPath["Выбор socket path<br/>--socket или /run/fic/fic.sock"]
    socketPath --> interval["Startup snapshot I и P<br/>--interval / GLOBAL / defaults"]
    interval --> signals[Регистрация SIGTERM/SIGINT]
    signals --> startupApply[fail-closed initPolicyRegistry + apply enabled non-FIREWALL policies]
    startupApply -->|registry rebuild error| registryFatal([audit + exit with error])
    startupApply -->|registry rebuild success| startupFirewall[FIREWALL full reconciliation]
    startupFirewall -->|есть ошибки| startupWarn[записать ошибку и продолжить]
    startupFirewall -->|успешно| createSocket[create_server_socket]
    startupWarn --> createSocket
    createSocket --> started[fic daemon started]
    started --> mainLoop{g_stop == false}

    mainLoop --> poll[AdminSocketTransport poll]
    poll --> clients[accept/read/write до 32 клиентов]
    clients --> ready{готов JSON-запрос?}
    ready -->|да, не более одного за цикл| route[handle_request]
    route --> queue[поставить фреймированный ответ в bounded queue]
    queue --> periodic

    ready -->|нет| periodic{"now >= S+I и F+P?"}
    periodic -->|да| reload[initPolicyRegistry]
    reload -->|ошибка| keepRegistry[сохранить последний корректный registry<br/>audit error; skip apply/firewall]
    keepRegistry --> schedule
    reload -->|успех| applyAll[apply enabled non-FIREWALL policies]
    applyAll --> firewallReconcile[FIREWALL full reconciliation]
    firewallReconcile --> schedule[deadline от начала + завершение прохода]
    schedule --> mainLoop

    periodic -->|нет| mainLoop
    mainLoop -->|stop| cleanup[close socket и unlink]
    cleanup --> stopped([fic daemon stopped])
```

Контракт интервала, минимальной паузы и обновления старого GLOBAL.conf:
[Периодическое применение политик](periodic-apply.md).

Профиль выбирается только во время сборки. Runtime-проверка не ищет другой
профиль, а fail-closed подтверждает, что пакет запущен на предназначенной для
него ОС. `initPolicyRegistry()` передает один и тот же immutable профиль политикам
при первой и каждой последующей инициализации. Registry строится во временном
объекте и заменяет текущее состояние только после полного успеха. Ошибка
первичной инициализации останавливает daemon до создания socket; ошибка runtime
reload сохраняет последний корректный registry и запрещает связанный apply и
FIREWALL reconciliation. Профиль владеет интеграционными
данными systemd/login, SSH, sudo, PAM, display manager и DAC. Кандидаты команд
хранятся в едином типизированном реестре, а политики получают выбранный путь
через общий `PlatformExecutableResolver`; выбор backend конкретной графической
среды и стандартные FHS/kernel-пути остаются capability-зависимыми.

## 4. IPC-запрос от CLI или GUI

```mermaid
sequenceDiagram
    participant Client as fic-cli / fic-gui
    participant IpcClient as fic::ipc::Client
    participant Socket as /run/fic/fic.sock
    participant Daemon as fic daemon
    participant Router as handle_request

    Client->>IpcClient: request(JSON payload)
    IpcClient->>Socket: connect(AF_UNIX/SOCK_SEQPACKET)
    IpcClient->>Socket: send one JSON packet with api_version, max 64 KiB
    Socket->>Daemon: accept client fd
    Daemon->>Router: parse JSON and route command
    Router-->>Daemon: JSON response
    Daemon-->>Socket: nonblocking framed JSON with api_version, total max 1 MiB
    Socket-->>IpcClient: reassemble bounded response
    IpcClient-->>Client: parsed JSON
```

Transport не вызывает обработчик прямо из `accept`: ожидающие первый пакет и
не читающие ответ клиенты остаются в неблокирующем `poll`-контуре. Первый пакет
имеет deadline 2 секунды, запись ответа — 5 секунд, клиентский запрос целиком —
30 секунд по умолчанию. В одном цикле исполняется не более одного запроса,
поэтому мутации остаются последовательными, а periodic apply не блокируется
бездействующим соединением.

Основные команды IPC:

```mermaid
flowchart LR
    commands[command]

    commands --> status[status / shutdown / boot_id]
    commands --> listing[module_list / policy_list]
    commands --> readPolicy[policy_is_enabled / policy_is_disabled / policy_value]
    commands --> mutatePolicy[set_policy_value / enable_policy / disable_policy / reload_config]
    commands --> applyPolicy[apply_all / apply_module / apply_policy]
    commands --> logs[log_records / localization_bundle]
    commands --> tools[calc_hash / lock / unlock / lockstatus]
```

Команды дерева устройств обслуживает `fic-dick --daemon` на `/run/fic/fic-device.sock`.
Этот socket является административным request/response API для GUI/CLI и не
используется как hotplug event queue:

```mermaid
flowchart LR
    deviceCommands[device command]
    deviceCommands --> read[device_tree_revision / device_tree_snapshot flat batch / device_root / device_get / device_children current or include_disconnected / device_attributes / device_events]
    deviceCommands --> mutate[device_update_control_level / device_update_ignore_hierarchy / device_update_children_control / device_reset_control / device_delete]
    deviceCommands --> policyStatus[device_policy_status / desired and active revision]
    deviceCommands --> compat[udev_event root-only compatibility/testing path]
    deviceCommands --> permanent[device_check_permanent]
```

Runtime udev-события идут отдельно:

```mermaid
flowchart LR
    db[(devices.db desired policy)] --> compiler[DevicePolicyCompiler]
    compiler --> active[99-fic-devices.rules]
    udev[udev add/change] --> active
    active --> decision[direct / inherited / default decision]
    decision --> enforcer["fic-dick enforce: sysfs, no SQLite"]
    decision --> helper["fic-dick udev"]
    helper -->|bounded datagram| eventSock["/run/fic/fic-device-events.sock"]
    eventSock --> auth[SO_PASSCRED root sender check]
    auth --> queue[bounded RAM queue]
    queue --> process[common process_device_event]
    overflow[overflow / delivery failure] --> dirty[reconciliation required]
    dirty --> reconcile[full udev/sysfs reconciliation]
    reconcile --> process
```

Initial inventory больше не строится через `udevadm trigger --action=add`.
При старте `fic-dick --daemon` выполняет full reconciliation текущего
udev/sysfs состояния, затем проверяет `permanent` устройства. Udev event stream
рассматривается как notification mechanism: событие сообщает, что состояние
могло измениться, а authoritative состояние берется из фактического udev/sysfs
inventory.

`device_tree_snapshot` — read-only batch-контракт для операций GUI, которым
нужно всё дерево. `fic-device-db` в одной read transaction получает revision,
рекурсивное дерево вместе с attributes, все occurrences для identity rules и
DC category state. `fic-dick` вычисляет effective policy по индексам в памяти и
возвращает flat список с `parent_id`, attributes, effective fields, `revision`
и `boot_id`. Повреждённая циклическая/слишком глубокая иерархия и превышение
лимита IPC response завершают запрос ошибкой. Существующие точечные команды и
`device_events` не изменены.

`device_update_control_level`, `device_update_ignore_hierarchy`,
`device_update_children_control` и `device_reset_control` являются изменениями
желаемого состояния. До записи daemon оценивает последствия: если изменение
сделало бы подключённое динамическое устройство эффективным `blocked`, операция
отклоняется целиком (`blocking_connected_devices[]`, без изменения БД и
revision). Иначе изменение сохраняется, синхронно компилируется candidate,
атомарно публикуются rules и выполняется udev reload. Немедленная sysfs-
деактивация подключённых устройств этими командами не выполняется; запрет
применяется при следующем подключении. Если изменение сделало запрещённым
присутствующее статическое оборудование, факт передаётся основному daemon'у
(`static_device_incident`).

## 5. Изменение и применение политики

```mermaid
flowchart TD
    clientCommand[CLI/GUI command] --> json[JSON request]
    json --> router[handle_request]

    router --> commandType{command}

    commandType -->|set_policy_value| setFn[set registry module policy value]
    setFn --> getPolicy[getPolicyClass]
    getPolicy --> validate[policy.validate value]
    validate --> postprocess[policy.postprocessingValue]
    postprocess --> moduleConfig[ModuleConfigFileHandler module]
    moduleConfig --> saveValue[setValue and saveConfig]
    saveValue --> reloadAfterSet[fail-closed initPolicyRegistry]
    reloadAfterSet -->|ошибка| savedButNotLoaded[API error: config saved,<br/>old registry retained]

    commandType -->|enable_policy| enableFn[enable]
    enableFn --> enableConfig[ModuleConfigFileHandler.enableParam]
    enableConfig --> reloadAfterEnable[fail-closed initPolicyRegistry]
    reloadAfterEnable -->|ошибка| savedButNotLoaded

    commandType -->|disable_policy| disableFn[disable]
    disableFn --> disableConfig[ModuleConfigFileHandler.disableParam]
    disableConfig --> reloadAfterDisable[fail-closed initPolicyRegistry]
    reloadAfterDisable -->|ошибка| savedButNotLoaded

    commandType -->|apply_all / apply_module / apply_policy| reloadBeforeApply[fail-closed initPolicyRegistry]
    reloadBeforeApply -->|ошибка| applyRejected[API error; no policy apply]
    reloadBeforeApply -->|успех| apply[apply]
    apply --> chooseScope{scope}
    chooseScope --> roots[deterministic requested roots]
    roots --> planner[PolicyExecutionPlanner]
    planner --> enabledOnly{current policy enabled?}
    enabledOnly -->|no| skip[Disabled; do not expand dependencies]
    enabledOnly -->|yes| condition{dependency condition matches owner value?}
    condition -->|no| absent[edge is inactive; no result or diagnostic]
    condition -->|yes| dependencies[execute Required and Recommended dependencies first]
    dependencies --> requiredOk{all Required Applied?}
    requiredOk -->|no| blocked[dependent Failed; do not call Policy.apply]
    requiredOk -->|yes| capture[Logger ScopedCapture]
    capture --> caf[Policy.apply]
    caf --> osChange[Изменение ОС или конфигов утилит]
    osChange --> verify[Проверка persistent и обязательных runtime postconditions]
    verify --> cafResult{Все обязательные эффекты достигнуты?}
    cafResult -->|да| applied[Applied]
    cafResult -->|нет или частично| failed[Failed]
    applied --> log[Logger category daemon]
    failed --> log
    log --> diagnostic[filtered LogRecord]
    diagnostic --> result[PolicyApplyResult diagnostics]
    result --> response[IPC results per policy]
```

`ScopedCapture` действует только во время одного вызова `Policy::apply()` и
хранится в thread-local контексте `Logger`. Записи добавляются в capture после
проверки `AUDIT/log_level`, поэтому файловый журнал и diagnostics используют
одинаковую фильтрацию. Результат применения владеет копией структурированных
полей `timestamp`, `level`, `category`, `message`; состояние не сохраняется в
объекте `Policy`. Объем ограничивается на уровне одного capture и всего
IPC-ответа, а усечение обозначается `diagnostics_truncated`.

Параллельно daemon ведет security audit trail административных IPC-запросов
через `write_audit_log()`. Этот путь намеренно не использует `Logger` и всегда
включен независимо от `AUDIT/log_level`, в том числе при `NoLog`. Отдельное
исключение `boot_id`, `log_records`, `access_gate_status`, `prelogin_status` и
валидного `incident_status` предотвращает самогенерацию записей во время polling.
Для incident_status освобождение требует успешного parsing/schema validation;
некорректный запрос с этим command остаётся в аудите. Семантика существующих
четырёх исключений сохранена. `incident_raise`/`incident_clear` (включая ошибки)
и события IncidentController по-прежнему аудитируются; log_level не управляет
этим путём.

Security audit trail обоих daemon сериализуется общей реализацией `fic-core`
как JSON Lines. IPC event содержит authoritative `timestamp`, `component`,
typed `peer`, `command`, компонентный whitelist `request` и `result`; request
не копируется целиком. Ограничения строк и полной записи применяются до
финального `json::dump()`, поэтому каждая физическая строка остаётся валидным
самостоятельным JSON-объектом даже при усечении.

`Policy::apply()` сохраняет бинарный контракт. `true` означает, что
persistent-состояние проверено и все физически возможные и безопасные без
перезагрузки runtime-эффекты применены и подтверждены. Частичное выполнение
возвращает `false`; подробности остаются в diagnostics. Потенциально опасная
активация, например remount работающей файловой системы после изменения
`/etc/fstab`, не входит в обязательные runtime-действия.

FIREWALL использует единый `FirewallCoordinator` для всех nft mutations.
`IncidentController` выбирает `NORMAL` либо `INCIDENT_QUARANTINE` по доказанному
mode/severity с fail-closed ACTIVE/ISOLATE fallback. Thin incident adapter не
имеет своего nft executor. Direct apply, full reconciliation и ordinary rollback
проверяют ту же authority; ordinary tables и exclusive enforcement отсутствуют
в карантине. Clear/OFF/PASSIVE восстанавливают текущую ordinary configuration.

```mermaid
flowchart LR
    incident[IncidentController authority] --> coordinator[FirewallCoordinator]
    adapter[FirewallIncidentNetworkAdapter] --> coordinator
    policy[direct apply / rollback / periodic reconcile] --> coordinator
    conf[current FIREWALL.conf] --> coordinator
    coordinator --> desired[NORMAL or INCIDENT_QUARANTINE]
    desired --> prepared[prove journal + prepare all new ordinary obligations]
    prepared --> intent[durable ownership before/after + nonce]
    intent --> backend[existing FirewallBackend]
    backend --> batch[one checked JSON nft batch]
    batch --> proof[independent complete kernel state proof]
    proof --> completion[durable Prepared to Applied completion]
```

Подробный contract profiles, JSON exceptions, stateful replies, ownership,
exclusive compatibility, crash recovery и network scope находится в разделе
«Работа с FIREWALL» `fic/README.md`. Неизменный state повторно проверяется без
kernel write; unknown ownership/structure или failed postcondition — DEGRADED.

Запись конфигурационных файлов централизована в `fic-core`:

```mermaid
flowchart LR
    policy[policy or subsystem] --> options[FileHandlerOptions]
    options --> handler[FileHandler / ConfigFileHandler]
    handler --> writer[AtomicFileWriter]
    sudoGraph[SudoersConfiguration] --> writer
    sudoTx[SudoersScopedDefaultsTransaction] --> writer
    sysctlGraph[SysctlConfiguration] --> writer
    writer --> metadata{metadata policy}
    metadata -->|PreserveExisting| preserve[preserve existing uid gid mode]
    metadata -->|EnforceProvided| enforce[apply configured uid gid mode]
    writer --> durable[temp file + fsync + rename + directory fsync]
```

Создание отсутствующего файла по умолчанию запрещено и проверяется самим
`AtomicFileWriter`, в том числе при сохранении после чтения. Оно включается явно
только для управляемых сценариев: `/etc/sysctl.d/zzzz-fic.conf`, записи
конфигурации display manager, `/opt/fic/db/commandhash.txt` и managed
sudoers-файла. Поэтому чтение
отсутствующего системного конфига больше не имеет побочного эффекта.

`SudoersConfiguration` использует тот же низкоуровневый writer напрямую,
поскольку работает с графом файлов, а не с одним форматом `FileHandler`.
Требуемые метаданные остаются доменным решением вызывающего компонента.

`SysctlConfiguration` проверяет metadata-only topology штатного `sysctl.d`
loader: приоритет каталогов для одинаковых имён, `/dev/null` masks и глобальный
порядок имён. Любой выбранный regular `*.conf` после `zzzz-fic.conf` блокирует
apply независимо от содержимого. Разбирается только собственный artifact;
чужие effective values FIC не вычисляет. Параметры и provenance принадлежат
отдельным политикам, общий файл — `/etc/sysctl.d/zzzz-fic.conf`.
См. [SYSCTL lifecycle](sysctl-lifecycle.md).

Доверенные hashes системных команд обновляются только в границе пакетной
транзакции:

```mermaid
flowchart LR
    transaction[dpkg or RPM transaction] --> trigger[exact dpkg trigger or RPM affected path list]
    install[initial fic install] --> sync[fic --trust-sync-platform]
    trigger --> select[match paths to profile executable candidates]
    select -->|no matches| noop[success without package query or hash write]
    select -->|affected executable IDs| partial[fic --trust-sync-platform-affected]
    profile[compiled platform profile] --> select
    profile --> resolver[executable resolver]
    resolver --> sync
    resolver --> partial
    packageDb[local package metadata and file digests] --> verify[ownership and digest verification]
    sync --> verify
    partial --> verify
    verify -->|all available files valid| batch[calculate SHA-256 batch]
    batch --> atomic[one atomic commandhash.txt save]
    verify -->|any mismatch| reject[fail without hash changes]
    runtime[normal daemon runtime] --> checked[VerifiedProcessExecutor]
    atomic --> checked
```

`CommandHashStore` принимает только абсолютный путь к обычному файлу хотя бы с
одним execute mode bit. Target открывается один раз с `O_CLOEXEC`,
`O_NOFOLLOW` и `O_NONBLOCK`; тип и mode проверяются через `fstat`, а SHA-256
читается из того же descriptor. Поэтому final symlink и special files
отклоняются, FIFO не блокирует daemon, а между pathname validation и hashing
нет повторного открытия target. Intermediate symlink-компоненты сохраняются
для совместимости с usr-merge и другими platform layouts.

`VerifiedProcessExecutor` сохраняет этот открытый descriptor после совпадения
SHA-256 и передаёт его во внутренний execution path `ProcessExecutor`.
Запуск выполняется через `fexecve`: исходный pathname после проверки не
используется для выбора executable, даже при его удалении или атомарной замене.
Он сохраняется для `argv[0]` и diagnostics. Обычный `ProcessExecutor::execute`
сохраняет pathname-семантику. Pipes, timeout, process groups, credentials,
working directory и environment обслуживаются общей реализацией.

Оба execution path ограничивают сумму `standardOutput.size() +
standardError.size()` через `ProcessOptions::maxOutputBytes`: default 4 MiB,
0 допускает только пустой вывод; ровно budget разрешён. `standardInput` в
budget не входит. Default рассчитан на отдельные свойства/настройки команд,
DMI types 2/17 и метаданные одного пакета (dpkg md5sums / RPM file digests).
Для полного `nft -j list ruleset` и `udevadm info --export-db` callers явно
задают 32 MiB: эти ответы растут со всей конфигурацией firewall/device topology.
Другие callers сохраняют default. Это конечные operational limits; превышение
не разрешает использовать частичный ответ как успешный результат.

Readers атомарно резервируют долю общего budget; последний chunk сохраняется
частично, дальнейшие данные читаются и отбрасываются. При превышении parent
завершает process group через `kill(-pid, SIGKILL)` с fallback на `kill(pid,
SIGKILL)`, затем дожидается закрытия pipes и завершения threads. Мониторинг
продолжается после выхода лидера, пока не завершён pipe I/O; лидер остаётся
waitable до окончательного reap, чтобы его PID не переиспользовался перед
возможным group kill. Сохраняется polling interval 20 ms. Timeout также
контролирует ожидание pipe I/O потомков.

Результат содержит `outputLimitExceeded=true`, `timedOut=false`,
`success()==false` и diagnostic `configured process output limit exceeded
(N bytes)`. Overflow имеет приоритет над timeout, в том числе если лишние
байты обнаружены при финальном draining; `exitCode` сохраняет реальный статус
лидера и может быть 0. Распределение budget между stdout/stderr зависит от
порядка чтения, но внутри каждого потока сохраняется его префикс.

Для shebang-скриптов `fexecve` с `FD_CLOEXEC` возвращает `ENOENT`: в этом случае
только дочерний процесс снимает этот флаг и повторяет `fexecve` по тому же fd.
Интерпретатор получает доступ к скрипту через fd-путь (включая script `$0`);
повторного разрешения исходного pathname нет. Parent сохраняет `FD_CLOEXEC`
и закрывает свой fd через RAII на всех путях возврата. Этот контракт связывает
проверку и запуск с одним файловым объектом; он не предотвращает запись в
содержимое того же inode и не проверяет shebang-интерпретатор.

Для политик `Sudo` системная конфигурация рассматривается как единый include-
граф, а не как один `/etc/sudoers`:

```mermaid
flowchart LR
    sudoPolicy[Sudo policy] --> graph[SudoersConfiguration]
    graph --> mainFile[/etc/sudoers]
    graph --> includes[include files and directories]
    graph --> effective[effective Defaults and source locations]
    effective --> preflight[whole-graph preflight]
    preflight --> strategy{remediation strategy}
    strategy -->|scalar Defaults| managed[/etc/sudoers.d/99-fic.conf]
    strategy -->|authentication bypass| origin[typed FIC_AUTH original and replacement frames]
    strategy -->|scoped Defaults| wrappers[FIC_SUDO_DISABLED wrappers]
    managed --> visudo[verified visudo validation]
    managed --> provenance[durable global ownership journal]
    origin --> authJournal[Prepared ownership and selective compensation]
    authJournal --> visudo
    wrappers --> visudo
    visudo --> reload[reload graph and verify postcondition]
    visudo -->|failure| rollback[compensation or retained ownership provenance]
    provenance --> recovery[global failure retains provenance for recovery]
```

Клиенты не передают пути sudoers-файлов через IPC. Пути появляются только из
фиксированного `/etc/sudoers` и доверенного include-графа. Для `Defaults`
изменяются owned managed-файл и собственный EOF include-блок; политика `sudo_require_authentication` изменяет
в источнике только `NOPASSWD` и `authenticate`, не расширяя список разрешенных
команд.

#### Модели владения политик SUDO

Global Defaults, scoped suppression и authentication frames имеют независимое владение:

* **Managed scalar Defaults.** `sudo_env_reset`, `sudo_passwd_tries`,
  `sudo_securepath`, `sudo_timeout`, `sudo_exempt_group_disable` управляют
  значением через глобальную запись `Defaults` в FIC-owned
  `/etc/sudoers.d/99-fic.conf`. Чужие глобальные `Defaults` FIC не редактирует
  никогда. Typed journal связывает независимые ключи с общим container ID;
  durable file→EOF include→native proof предшествуют Applied. Последний
  release сначала делает файл инертным, снимает свой include, валидирует граф
  и условно удаляет disconnected файл. Для доказанного sudo-rs env_reset и
  отсутствие exempt_group удовлетворяются VerifiedByConstruction без записи.
  Подробнее: [SUDO rollback](rollback.md#sudo-rollback-dac--sudoedit).
* **Source-edit wrapper.** `sudo_disable_scoped_defaults` вынуждена временно
  деактивировать чужие записи, потому что глобальная запись не может отменить
  контекстную. Она оборачивает исходные физические строки в явные маркеры
  `#@FIC_SUDO_DISABLED_*` внутри того же файла и ничего не переписывает.
  Shared global ownership проверяется до мутаций и journal resolution;
  scoped release сохраняет чужие global assignments. Подробности порядка
  release для unterminated main и Conflict recovery — в SUDO rollback.

* **Authentication rewrite.** `sudo_require_authentication` сохраняет original
  и derived active replacement в `FIC_AUTH` frames. Journal независимо
  связывает ID/path с обоими digest. Typed parser и physical renderer меняют
  только auth tokens; compensation/recovery/release сохраняют foreign bytes.
  Requested другой policy защищает rollback даже при no-record состоянии;
  независимые source owners не вкладываются. Подробности:
  [authentication rollback](rollback.md#sudo-authentication-этап-c).

Диапазон include-подграммы, который понимает FIC, и fail-closed: директива
`@include` / `@includedir` / `#include` / `#includedir` распознаётся **до**
обработки комментариев (символ `#` одновременно является началом комментария и
частью legacy-директив); поддерживаются кавычки `"..."`, экранирование
пробельных символов обратным слэшем, экранирование обратного слэша, относительный
pathname (относительно каталога включающего файла), trailing inline-комментарий
и continuation через `\`. Всё, что FIC не умеет моделировать безопасно —
незакрытая кавычка, символы после pathname, подстановки `%` — приводит к
явному fail-closed, а не к тихому пропуску строки. Тихий пропуск недопустим:
он незаметно сузил бы активно подключённый граф и скрыл `Defaults`, которые
sudo всё равно применяет.

`sudo_securepath` сохраняет exact replacement semantics: заданный список
полностью заменяет effective `Defaults secure_path`, а не дополняет site-specific
каталоги. Build-time platform profile одновременно задаёт default политики и
значение свежего immutable `DAC.conf`: Debian 12/13 используют package default
classic sudo, Ubuntu 24.04/26.04 добавляют `/snap/bin`, ALT p11 использует свой
порядок каталогов. Существующий рабочий `DAC.conf` при upgrade не
перезаписывается. Validator разбирает именно path components: имена каталогов с
точкой допустимы, а отдельные `.`/`..`, relative, empty и ненормализованные
компоненты отклоняются.

Для политик `SYSCTL` поток выглядит так:

```mermaid
flowchart LR
    policy[SYSCTL policy] --> admission[Native loader and metadata topology]
    admission --> owned[Own artifact and journal proof]
    owned --> unchanged[Matching persistent state: runtime only if needed]
    owned --> prepare[Durable fresh or REFRESH intent]
    prepare --> cas[Own key CAS publication]
    cas --> runtime[Runtime ensure and read-back]
    runtime --> verify[Own state and priority recheck]
    verify --> commit[Applied and shared container witnesses]
    release[Ownership release] --> intent[Durable release intent and prepared inode receipt]
    intent --> physical[Conditional own-key removal]
    physical --> terminal[Durable RolledBack and survivor witnesses]
    terminal --> native[Verified native systemd-sysctl exact prefix]
    native --> warning[Auxiliary failure is warning only]
```

Отказ до публикации может сохранить предыдущий Applied только при доказанном
отсутствии эффекта. Неопределённая публикация остаётся Prepared и блокирует
shared writers; blind compensation отсутствует. Release не восстанавливает
историю ядра и не читает runtime значения. Если внешнего источника нет,
нативный helper может оставить текущее значение. Подробнее:
[SYSCTL apply/release](sysctl-lifecycle.md).

SSH-политики аналогично перечитывают записанный файл, получают все эффективные
значения через проверяемый `sshd -T`, а затем отдельно аудируют полный граф
`Include` и условные `Match`-переопределения. Скалярный параметр должен иметь
единственное ожидаемое значение; `Port` дополнительно проверяет полный набор
портов и порты effective-`ListenAddress`. Неоднозначный include-граф и
ослабляющее условное значение обрабатываются fail-closed. Общий
`SshConfigSyntax` используется и редактором основного файла, и отдельным
`SshConfigAudit`; дочерний include наследует копию текущего `Match`, не изменяя
контекст содержащего файла. После проверки выполняется reload активного
`ssh.service`/`sshd.service` через проверяемый `systemctl`. Неуспешный reload
считается частичным применением и возвращает ошибку. Для `/etc/fstab`
выполняется повторный разбор записанного файла, но runtime remount намеренно
исключен как потенциально опасное действие.

PAM-политики разделяют намерение политики, provider и конкретный файл
параметров:

```mermaid
flowchart TD
    authPolicy[logical PAM policy] --> capability[security capability]
    capability --> provider[provider descriptor / semantic backend single source]
    provider --> grammar[module / config topology / grammar / bindings]
    grammar --> topology[topology strategy]
    topology --> profile[platform composition]
    profile --> services[capability-specific scope and search roots]
    services --> graph[PamConfiguration effective include graph]
    graph --> providers[PamProviderInspector provider verification]
    providers --> conflict{exactly one supported provider per service?}
    conflict -->|no| reject[fail closed without write]
    conflict -->|yes| checks[topology and config/module file checks]
    checks --> semantics[provider-specific effective-state evaluation]
    semantics --> flow[PamControlFlowAnalyzer successful-path proof]
    flow --> verifier[PamCapabilityVerifier enforcement state]
    verifier --> storage[capability configuration mode]
    storage --> optionFile[provider config codec]
    storage --> moduleArgs[parsed PAM module argv codec]
    optionFile --> snapshot[raw config and metadata snapshot]
    moduleArgs --> snapshot
    snapshot --> writer[AtomicFileWriter root:root 0644]
    writer --> reload[reparse effective config and PAM graphs]
    reload --> postcondition[provider / module / value postcondition]
    postcondition -->|failure| rollback[restore and verify snapshot]
```

Граф учитывает `@include`, `include` и `substack`; границы `substack`
сохраняются для Linux-PAM semantics numeric jumps, `done`, `die` и `reset`.
`PamControlFlowAnalyzer` символически проверяет, что успешный путь не обходит
обязательный provider; неизвестный модуль считается недетерминированным и не
может служить доказательством безопасности. Циклы, превышение лимитов и
неподдерживаемый control syntax отклоняются fail-closed. Capability lockout распознает
`pam_faillock`, `pam_tally2` и `pam_tally`, quality — `pam_pwquality`,
`pam_passwdqc` и `pam_cracklib`, history — `pam_pwhistory` и
`pam_unix remember=`. Capability-aware registry публикует только точные
mappings выбранного provider. `pam_pwquality` получает minlen/minclass,
user/GECOS checks, difok и class credits; `pam_passwdqc` получает native
five-field `min`, passphrase, match, similar и retry. Общий
`password_quality_enforce_for_root` кодируется provider backend'ом как
pwquality flag либо passwdqc `enforce=everyone|users`. Конфликтующие или
неподдерживаемые alternative providers диагностируются, но не мигрируются.
Descriptor является единственным источником provider capability, module name,
config grammar, semantic backend, config topology, policy bindings и
required/optional external config argument. Capability composition дополнительно
выбирает storage mode: provider config file либо arguments существующего PAM
module rule. Topology отдельно описывает
primary path, fallback paths, drop-in directories, precedence и semantics
explicit PAM config argument; platform composition может заменить эти данные.
Для passwdqc required `config=` должен присутствовать ровно один раз и
совпадать с platform path; тот же contract использует capability verifier
activation и option policies. В modern target versions optional `conf=`
поддерживает `pam_pwhistory`; Debian 12 с Linux-PAM 1.5.2 выбирает argv-backed
semantics без external config contract. В этом legacy backend отсутствие
`remember=` означает native default `remember=10`, тогда как явный
`remember=0` отключает effective history. Typed state хранит assignment как
optional override: capability verification использует effective default, а
postcondition конкретной depth policy сравнивает requested effective value.
`pam_faillock` сохраняет optional
`conf=`. `pam_pwquality` из
libpwquality 1.4.5 читает native default topology и не поддерживает `conf=`;
такой argument отклоняется fail-closed.

`PwqualityConfigEvaluator` начинает с native defaults libpwquality 1.4.5,
читает lexical `pwquality.conf.d/*.conf`, затем main `pwquality.conf` и после
этого применяет argv каждой `pam_pwquality` invocation. Он вычисляет typed
state, включая integer clamps, signed credits, `enforcing` и SET-style
`enforce_for_root`. Unknown/invalid/unreadable/untrusted input даёт `Broken`;
валидный final `enforcing=0` даёт `Ineffective` в `SecurityEffective`, но
остаётся допустимым в `Structural`. Profiles с subject scope
`AllPamSubjects` считают валидный final `local_users_only` состоянием
`Ineffective` в
`SecurityEffective`: FIC не объявляет enforcement для всех PAM identities,
когда provider ограничен локальными пользователями. Исключение задаётся
явным typed scope: ALT `pam_passwdqc` имеет `LocalUsersOnly` и проверяется
только в `system-auth-local-only`, поэтому SSS password branch не обязана
содержать локальный provider. Option policies используют
эту security-effective semantics после изменения значения; activation policy
отдельно доказывает только структурную подключённость provider.

Preflight и postcondition проходят через один provider semantic backend.
Для pwquality prospective state вычисляется тем же последовательным parser'ом,
что и final state: SET-style `enforce_for_root=0` означает присутствующий flag,
а повторные argv options имеют last-wins semantics. Policy layer не реализует
отдельную pwquality grammar. Для generic providers, пока нет полного evaluator,
capability, option и flag одинаково отклоняют unmanaged drop-in либо fallback
при отсутствующем managed primary как `Broken`. Если explicit config argument
по descriptor semantics заменяет native topology, неактивные native inputs в
эту проверку не входят.

Raw config mutation также dispatch'ится через provider strategy.
`PamProviderConfigFile` использует ASCII case-insensitive key matching для
pwquality и сохраняет case-sensitive поведение generic providers; policy layer
не выбирает native equality rules. Изменяемые case-variant assignments
переписываются canonical lowercase key и одинаковым requested value, поэтому
более поздний variant не может восстановить старое effective state. SET flags
сопоставляются без учёта регистра. Для pwquality provider strategy использует
native `SetPresence` syntax: bare directive, assignment с любым value и
whitespace-value form одинаково означают enabled. Уже effective occurrence не
вызывает запись и не создаёт semantic duplicate; disable neutralizes все такие
case-insensitive occurrences. Generic providers сохраняют `BareOnly` syntax.

Line reader повторяет boundary libpwquality 1.4.5
`PWQSETTINGS_MAX_LINELEN=1023`: допустимо не более 1022 байт до newline либо
EOF. Строка из 1023 байт отклоняется как malformed и с newline, и как exact
final EOF chunk; короткая финальная строка без newline допустима.
Для `password_min_length` положительный credit отклоняет positive
postcondition: libpwquality может зачесть его и принять пароль короче
effective `minlen`; нулевые и отрицательные credits сохраняют true-length
semantics.

`PasswdqcConfigEvaluator` разбирает все поддерживаемые native directives в
typed state, применяет last-wins порядок и рекурсивно вычисляет `config=` точно
в месте directive. Ввод ограничен по глубине/размеру; include loop, missing,
symlink/non-regular, небезопасные ownership/permissions, unknown либо invalid
native directive отклоняют весь state до mutation. После canonical изменения
root-файла сравнивается effective значение с учётом nested configs. Общий
`PamOptionPolicy` дополнительно сохраняет raw snapshot и metadata до записи:
ошибка любой последующей file/provider/PAM-graph postcondition вызывает
rollback с обязательной проверкой; failure rollback диагностируется как
potentially degraded state.
Snapshot validation является optimistic, а не строгим atomic CAS для
arbitrary non-cooperating writers: identity/content/metadata проверяются перед
`rename(2)`, а installed output повторно читается сразу после него. Это сужает
и обнаруживает часть гонок, но не устраняет окно между последней precondition
check и `rename(2)`; rollback разрешён только для точно распознанного output.
Daemon PAM policies обычно меняют канонический provider-конфиг только после
доказательства, что topology уже effective во всех существующих целевых
службах. Исключение задаётся capability metadata: legacy `pam_pwhistory`
атомарно меняет только `remember=` и `enforce_for_root` в однозначно найденном
parsed module rule, сохраняя `use_authtok` и разрешённые unrelated arguments.
Source читается через проверенный `O_NOFOLLOW` fd, после записи заново строится
effective graph; ошибка postcondition откатывает exact snapshot. Отдельный offline package-integration
manager для ALT p11 может атомарно включать и отключать FIC-owned topology по
явной команде администратора; он не вызывается daemon policies.

Обычные symlink в PAM service/include paths отклоняются. Единственное
исключение — точный native alias и конечный набор его targets, явно заданные
`PamTrustedServiceAlias` выбранного platform profile. Resolver принимает
только relative basename внутри того же declared PAM config directory,
сверяет exact target allowlist, открывает target через directory fd и
`openat(O_NOFOLLOW|O_CLOEXEC)`, затем проверяет regular type, trusted owner и
отсутствие group/other write. Symlink chain, absolute target, `..`, directory
escape и неизвестный target fail closed. Device/inode сверяются при чтении,
alias повторно разрешается после чтения, а `PamRule::source` указывает на
authoritative regular target. ALT p11 описывает таким способом только штатные
selectors `/etc/pam.d/system-auth` и `/etc/pam.d/system-policy` с их отдельными
package-owned allowlists; Debian/Ubuntu alias permissions не объявляют.
Capability activation policies независимо обеспечивают выбранные providers как
структурный системный invariant. Option policies имеют на них Recommended, а не
Required dependency: externally managed корректная topology остаётся
допустимой, но отсутствующая topology всё равно отклоняется их Structural
preflight.

Generated PAM policy defaults разрешаются из выбранных quality/history
providers. Central CMake не ветвится по distro id, поэтому composition может
независимо сочетать passwdqc или pwquality с наличием либо отсутствием
pwhistory.

`validatePlatformProfile()` проверяет PAM config topology до runtime:
primary, fallback и drop-in paths должны быть абсолютными и нормализованными;
file paths и drop-in directories не могут дублироваться или конфликтовать;
fallback/drop-ins требуют primary, а primary совпадает с managed
`capability.configPath`. Precedence и explicit-config semantics проверяются
exhaustive switch'ами и согласуются с provider descriptor. Pwquality backend
дополнительно требует native primary, `DropInsThenPrimary` и отсутствие
explicit config replacement.

`PamTopologyManager` отделяет `inspect/canEnable/enable/disable` от provider
configuration. Typed strategy выбирает `PamAuthUpdate` для Debian/Ubuntu,
`AltTcbManaged` для mutable ALT lockout/history и `StaticVerifyOnly` для native
ALT passwdqc. Generic activation policy знает только capability, никогда не
ветвится по distro и всегда сначала использует `manager.inspect()` как
authoritative strategy/ownership decision. После `enable()` она повторно
проверяет manager state, а затем независимо заново строит actual PAM graph и
выполняет Structural verification; ни одна из этих проверок не заменяет другую.
Password-history config и topology остаются разными состояниями: Debian 13 и
Ubuntu изменяют `pwhistory.conf` только после доказательства active effective
stack, Debian 12 изменяет argv существующего `pam_pwhistory.so`, а ALT использует
отдельный serialized TCB topology manager.

Политики `IDENTITY_ACCESS/PASSWORD_AGING` управляют `/etc/login.defs` через
shared managed-block backend `IdentityLoginDefs`
(`fic/src/modules/identity_access/shared/login_defs/`): пять config-policy
задают `PASS_MIN_DAYS`, `PASS_MAX_DAYS`, `PASS_WARN_AGE`, `UID_MIN` и
`UID_MAX` в типизированных sub-block'ах общего FIC-контейнера в логическом
EOF. Плоский `LoginDefsFileHandler` остаётся только утилитой чтения/правки и
не участвует в ownership. Rollback-решения и operational `loadExpected()`
используют отдельный native consumer-effective reader (last-wins, ведущие
пробелы/комментарии, no-value assignment не заменяет ранее полученное
значение); relation-валидация (`PASS_MIN_DAYS <= PASS_MAX_DAYS` при
`MAX != -1`, `UID_MIN <= UID_MAX` в полном диапазоне `uid_t`) выполняется на
native-effective состоянии кандидата. Две operational policy объявляют
Required dependencies через общий policy dependency graph и после их
применения повторно читают фактический `login.defs`. Начальный
`IDENTITY_ACCESS.conf` генерируется при сборке из defaults выбранного
platform profile, а не из состояния build host. Одни и те же CMake platform
constants генерируют этот config и C++ header, из которого
`PasswordAgingPolicyDefaults` инициализирует runtime policy metadata.

Operational apply перечитывают effective defaults и локальные аккаунты на
каждом проходе; fail-fast `Failed` не отменяет уже выполненные chage. Повторный
проход проверяет всех заново, persistent cursor отсутствует. Disable
operational policy не восстанавливает исторические параметры аккаунтов.

`regular_user_uid_min/max` задают login.defs defaults native `useradd` и
selection scope operational policy. Debian/Ubuntu `adduser` может выбирать UID
по собственному adduser.conf (FIRST_UID/LAST_UID), передавая его в useradd явно.
Единый scope для всех frontends — отдельный архитектурный вопрос, здесь не
решается; новых UID-политик/изменений scope нет. Native доказательства и
проверенные версии: [PASSWORD_AGING validation](password-aging-native-validation.md).


Базовые политики `IDENTITY_ACCESS/USER_CREATION` управляют только defaults для
будущих локальных пользователей backend `ShadowUseradd`: `HOME`, `SKEL`,
`SHELL` и именованным `GROUP` в `/etc/default/useradd`, а также `CREATE_HOME`
и `USERGROUPS_ENAB` в shared managed-block контейнере `/etc/login.defs`.
Они не создают пользователей, группы
или каталоги и не изменяют существующие accounts. USER_CREATION использует
consumer-aware last-wins parser; `/etc/default/useradd` хранит собственный
FIC managed block в logical EOF, а login.defs политики используют общий
с PASSWORD_AGING контейнер `IdentityLoginDefs`;
foreign assignments, включая duplicates, остаются byte-for-byte. Каталоги и shell должны существовать,
shell должен разрешаться в обычный executable file и при наличии `/etc/shells`
входить в него под запрошенным именем, а
`GROUP` должен однозначно существовать в локальном `/etc/group`. Поддержка
frontend, игнорирующих shadow-utils defaults, намеренно не входит в этот
контракт.

`user_default_supplementary_groups` использует отдельную platform capability.
На Debian 12 и Ubuntu 24.04 она управляет extra-groups частью `adduser` через
`ADD_EXTRA_GROUPS` и `EXTRA_GROUPS` в `/etc/adduser.conf`; raw `useradd` этих
defaults не получает. На Debian 13, Ubuntu 26.04 и ALT p11 она управляет
`GROUPS` в `/etc/default/useradd` через shadow-utils 4.17.4. `adduser` на
Debian 13 и Ubuntu 26.04 вызывает `useradd` без `-G`, но затем может
добавить memberships из
`USERGROUPS`/`USERS_GROUP` и `EXTRA_GROUPS`, поэтому policy не обещает полный
итоговый exact set для каждого frontend. Логический список хранится как
canonical JSON array. Для shadow provider пустой список задаётся FIC-owned EOF
assignment `GROUPS=`. Shadow 4.17 очищает внутренний `user_groups`, хотя
`useradd -D` после предшествующего непустого assignment может показывать старый
`def_groups`; real-user probes подтверждают отсутствие memberships. Для adduser
provider empty задаётся managed `ADD_EXTRA_GROUPS=0` без managed
`EXTRA_GROUPS`. Foreign значения при этом не удаляются.

Каждая включённая поддерживаемая политика defaults `useradd`/`adduser` устанавливает собственный
sub-block и journal даже при совпадающем foreign default; только доказанный
owned repeat допускает zero-write. Все пять scalar PASSWORD_AGING политик
также требуют OwnWhileEnabled в общей таблице IdentityLoginDefs: совпадающий
foreign default не заменяет собственные sub-block/journal. Поэлементный rollback
освобождает только доказанную запись, без восстановления foreign snapshot.
`GROUP` и `USERGROUPS_ENAB` независимы: SUCCESS настройки GROUP не означает
назначение этой группы при private-group механизме. Подробнее —
[USER_CREATION ownership/native contract](rollback.md#user_creation-ownership-и-native-consumer).

Rollback defaults `useradd`/`adduser` использует ownership-release: journal хранит только
точные FIC assignments текущего/предыдущего refresh, но не foreign значения и
не snapshot файла. Apply добавляет один policy sub-block в общий EOF container;
refresh A→B выполняется одной conditional atomic replacement без окна release.
Rollback удаляет только доказанный sub-block, сохраняя peer sub-blocks и foreign
bytes; после удаления естественно проявляется актуальное последнее foreign
значение. Native probes пакетов shadow 4.13 и 4.17 на всех пяти production
profiles подтвердили exact-key/last-wins semantics `/etc/default/useradd`;
`HOME_FOO` не является `HOME`, а `GROUPS` не является `GROUP`. На ALT p11
группы, назначенные `useradd` через `GROUPS`, отделены от наследования через NSS.

ALT p11 `alterator-users 10.25-alt1` читает непустой
`/usr/share/install3/default-groups` как замену встроенного списка и объединяет
с ним все обычные файлы из `/usr/share/install3/default-groups.d` через
whitespace split и `sort -u` при каждом вызове `create_account()`. Drop-ins
additive-only и не имеют late precedence; пустой основной файл игнорируется.
При enabled `libnss-role` backend принудительно оставляет `users` и исключает
из явного списка группы, уже входящие в системную роль `users`. Поэтому ни
точная замена, ни пустой список через FIC-owned drop-in этого frontend
невыразимы. Политика управляет `/etc/default/useradd` и имеет тот же ресурс
при установленном и при отсутствующем `alterator-users`.

На ALT p11 `alt_ldap_users_default_groups` управляет отдельным ресурсом
`/usr/lib/alterator/backend3/ldap-users`. В штатном пакете параметр
`default_groups` используется маршрутами local, LDAP/Kerberos и AD. Политика
сохраняет JSON-массив имён и заменяет только однозначное строковое присваивание.
Пустой массив задаёт `default_groups=""`. При отсутствии пакета политика не
создаёт файл. В local-маршруте Alterator после `useradd` применяет собственный
список через `usermod -G`, поэтому результат зависит от вызванного frontend.
Контракт FIC ограничен присваиванием `default_groups` и действует независимо
от режима Alterator. Штатная замена файла по данным RPM database завершает
старый цикл владения и позволяет начать новый с исходным значением
установленной версии. В проверенном штатном RPM предупреждение `egrep`
прерывает LDAP-маршрут до назначения групп. Результаты на исходном RPM и
после диагностической замены вызова в Docker зафиксированы в
[HANDOFF](HANDOFF.md#alt-p11-supplementary-groups).

`alt_role_groups` эксклюзивно управляет конфигурацией наследования
`libnss-role` на ALT p11. JSON-объект вида
`{"users":["audio"],"localadmins":["wheel"]}` полностью задаёт `/etc/role`.
`{}` задаёт отсутствие правил. Apply восстанавливает заданный `/etc/role`
после стороннего изменения, замены или удаления файла. Rollback допускается
по доказанному состоянию FIC и сохраняет первоначальный снимок. При каждом
apply новые обычные `.role` из
`/etc/role.d` нейтрализуются, включая поставляемые RPM: `example.role`
становится относительной ссылкой на переименованный `example.fic`.
`libnss-role` сканирует только обычные файлы с расширением `.role`, поэтому
прежнее правило перестаёт участвовать в NSS, в том числе для уже созданных
пользователей. Вложенное наследование вычисляет сама библиотека. Политики
не меняют NSS-топологию и прямое членство в группах. Обе новые политики
отключены по умолчанию. [Контракт rollback](rollback.md#группы-alterator-и-libnss-role-на-alt-p11).

`PasswordAgingPolicyDefaults` не используются как semantics отсутствующего
`login.defs` key. Для отсутствующих `PASS_MIN_DAYS`/`PASS_MAX_DAYS` явно
моделируется shadow-utils sentinel `-1`; отсутствие peer `UID_MIN`/`UID_MAX`
отклоняется fail-closed. После Required dependencies operational policies уже
требуют все управляемые keys в состоянии `Unique`.

Bulk aging перечисляет только явно открытый local passwd file и structured
local shadow backend: `/etc/shadow` на Debian/Ubuntu, per-user TCB на ALT p11.
Физические записи passwd/shadow разбираются строго по полям; malformed или
duplicate запись прерывает весь preflight. TCB открывается descriptor-relative
через `open`/`openat` с `O_DIRECTORY` и `O_NOFOLLOW` для root, user directory и
shadow file. Отсутствующий shadow state любого выбранного account блокирует
операцию до первого `chage`.

Все accounts с UID 0 исключены из bulk и обрабатываются root policy независимо
от имени. До первого
изменения полностью проверяются config, local accounts, `chage` resolver и
command hash; запись выполняется только trusted `/usr/bin/chage` с отдельными
argv `-m/-M/-W -- user`. После каждого вызова structured state перечитывается,
включая обязательную неизменность `sp_lstchg`. Password hashes не сохраняются
в model и не попадают в diagnostics.

Single option apply всегда сохраняет валидное resulting состояние пары.
Произвольный coordinated переход обеих границ не является транзакцией: если
ни один из двух возможных промежуточных states невалиден, отдельные apply
fail-closed. Статическое направление dependency между MIN/MAX намеренно не
вводится. `PASS_MAX_DAYS=-1` является допустимым sentinel unlimited независимо
от `PASS_MIN_DAYS`, но не является FIC policy default: policy defaults всех
profiles равны `0/99999/7`, а UID range равен `1000..60000` на Debian/Ubuntu и
`500..60000` на ALT p11.

Package integration не меняет эту границу. DEB-пакет `fic` для Debian и Ubuntu
устанавливает принадлежащие пакету, по умолчанию выключенные
`pam-auth-update` profile declarations: `fic-faillock-*` кодируют три selector
strategy и общий `authfail`, `fic-pwquality` подключает `pam_pwquality`, а
`fic-pwhistory` — password-history check. `postinst configure` вызывает только
`pam-auth-update --package`; activation policies включают только FIC-owned
profiles. Уже выбранный distro `pwquality` считается external compliant
topology: он удовлетворяет PasswordQuality, но FIC его не усыновляет и никогда
не передаёт в `--disable`. После activation Structural verifier анализирует
новый effective graph. Policy values
остаются в `faillock.conf`; history values находятся в `pwhistory.conf` на
modern profiles и в `pam_pwhistory.so` argv на Debian 12. ALT p11 не получает эти files и
не вызывает Debian-specific mechanism. RPM устанавливает выключенную facility
`control fic-pam-faillock`, которая через offline `fic` manager управляет
только FIC-owned blocks в typed platform targets: authentication+account в
`system-auth-local-only` и authentication в
`system-auth-use_first_pass-local-only`. Manager сохраняет отдельную исходную
строку `pam_tcb` каждого target, включая `use_first_pass`, для exact disable,
доказывает resulting AuthenticationLockout для основного local stack и
configured services, использующих дополнительный auth target, через общий
analyzer/verifier и откатывает exact bytes всех записанных targets при failed
postcondition. Это сохраняет local-only contract в `sss` mode. До записи
manager обходит effective include/substack
graph целевых authentication services и отклоняет любой не принадлежащий FIC
`pam_faillock`; простой global grep не используется. Замена `pam_tcb required`
на `sufficient` разрешена только когда `pam_tcb` является последним
исполняемым auth rule локального файла. Operational failure самого
`pam_faillock preauth`, завершивший stack fail-closed, не считается обходом
`authfail`; credential failure до достижения provider остаётся нарушением.
Это различение не создаёт успешного authentication path и не ослабляет
проверку bypass. Штатный early-success `gdm-password` для группы
`nopasswdlogin` моделируется отдельно как `ExplicitPasswordlessLogin`: trusted
contract сопоставляет exact service/module/source/simple control/ordered argv,
а acceptance остаётся видна в analyzer evidence. Политика
`disable_nopasswdlogin` использует единый backend адресного подавления
PAM-правил на ALT p11, Debian 12/13 и Ubuntu 24.04/26.04.
Типизированные managed targets отделены от trusted bypasses анализатора.
Политика сохраняет исходный raw-фрагмент и связывает физическую обёртку
с MutationJournal. Scoped rollback восстанавливает доказанный фрагмент
с сохранением соседних административных изменений. Потеря физического
доказательства требует подтверждения штатного пакетного содержимого
или отсутствия активного эффекта. После внешних изменений ограничение
восстанавливается очередным успешным apply. Непрерывное действие между
внешней заменой и apply выходит за принятый контракт.
Это Recommended dependency lockout policies.
Подробности изложены в [контракте rollback](rollback.md#pam-nopasswdlogin-suppression).
ALT `pam_pwhistory` активируется отдельной facility
`control fic-pam-pwhistory enabled|disabled` и использует собственные markers.

Классы identity-модуля разделяют policy metadata и владение системной
конфигурацией:

```mermaid
flowchart TD
    base[IdentityAccessPolicy] --> pamBase[PamPolicy]
    base --> sssdBase[SssdPolicy]
    base --> krbBase[KerberosPolicy]
    base --> nssBase[NssPolicy]
    base --> composite[CompositePolicy]
    pamBase --> pamConfig[PamConfiguration / PamOptionFile]
    sssdBase --> sssdConfig[SssdConfiguration]
    sssdBase --> sssdOffline[sssd_offline_credentials_expiration]
    sssdOffline --> sssdRuntime[SssdRuntime restart / rollback]
    krbBase --> krbConfig[KerberosConfiguration]
    krbBase --> ticketLifetime[kerberos_ticket_lifetime]
    nssBase --> nssConfig[NssConfiguration]
    composite --> participants[ConfigurationParticipant list]
    participants --> prepared[PreparedConfigurationChange list]
    prepared --> commit[persistent commit all]
    commit --> verifyPersistent[verify persistent all]
    verifyPersistent --> activate[runtime activation]
    activate --> verifyEffective[verify effective all]
    commit -->|failure| rollback[reverse rollback and verification]
    verifyPersistent -->|failure| rollback
    activate -->|failure| rollback
    verifyEffective -->|failure| rollback
```

`Policy` объявляет immutable dependencies как полные `PolicyRef` со strength
`Required` или `Recommended` и declarative condition. Без указанного условия
действует `Always`; `OwnerValueEquals` сравнивает текущее значение policy,
объявившей dependency, с literal. Отсутствующее или несовпадающее
значение делает ребро неактивным: target не выполняется, не попадает в
result и не создаёт diagnostic. Disabled owner останавливается до вычисления
условий.

После регистрации всего candidate registry dependency graph проверяется на
missing/self/duplicate edges и cycles по всем объявленным рёбрам независимо
от их runtime-условий. Один owner может объявить только одно ребро к
каждому target, даже если сила или условие различаются. Literal в
`OwnerValueEquals` валидируется типом значения owner policy. Любая ошибка
сохраняет предыдущий registry и не допускает mutations.

Planner раскрывает граф только для enabled узлов, выполняет shared
dependency один раз и не возвращает hard-excluded module через активное
dependency edge. Все автоматически обработанные dependencies входят в
`PolicyApplySummary`, но успех request определяется только результатами
исходных requested roots. Failed/Disabled Required dependency блокирует dependent
с `Failed`; Recommended создаёт warning diagnostic, но не определяет результат
собственного `Policy.apply()`.

Вложенные `Policy` в composite не используются: только внешний объект в
`PolicyRegistry` сначала явно регистрирует каждый модуль вместе с его
`PolicyModule::view`, а затем добавляет policies только в известные модули.
`ModuleView` не выводится из имени модуля; конфликт metadata и ссылка policy на
неизвестный module являются ошибками регистрации. Dependency metadata
замораживается при добавлении policy, а полный DAG валидируется до замены
registry. Пустой модуль допустим.

Кандидат наследует назначение `PolicyRegistry`. Для `Operational` до проверки
графа требуется успешная первая загрузка файла каждым экземпляром политики.
Пустой читаемый файл проходит эту проверку. Отдельная проверка схемы при
старте сохраняется. Публикация через `swap` происходит только после всех
проверок. Ошибка при старте исключает обычный запуск. При ошибке перестроения
сохраняется предыдущий реестр, а зависимые apply и reconciliation прерываются.
Уже записанные изменения конфигурации остаются на диске.

`UninstallRollback` сохраняет метаданные владельцев при недоступности
конфигурации. Обычное применение запрещено. Ограничения IPC и требования
к доказательствам при удалении описаны в [package lifecycle](package-lifecycle.md).

Через вложенные `PolicyModule::submodules` registry владеет объектами
`Policy`, их `moduleConf`, `policyName` и значением. Composite владеет
подсистемными `ConfigurationParticipant`, и все они готовят изменения до
первой записи. Координатор является компенсирующей транзакцией, но не заявляет
crash-atomicity нескольких файлов без transaction journal.

## 6. Карта модулей и политик

```mermaid
flowchart TB
    init[initPolicyRegistry] --> arr["vector&lt;unique_ptr&lt;Policy&gt;&gt;"]

    arr --> dac[DAC]
    dac --> dacMode[ModeAndOwner]
    dacMode --> dacProfiles[mode_and_owner_profiles]
    dac --> sudo[Sudo]
    sudo --> sudoEnvReset[sudo_env_reset]
    sudo --> sudoPassTries[sudo_passwd_tries]
    sudo --> sudoSecurePath[sudo_securepath]
    sudo --> sudoTimeout[sudo_timeout]
    sudo --> sudoRequireAuthentication[sudo_require_authentication]

    arr --> sysctl[SYSCTL]
    sysctl --> fsKernel[FSKernelProtection]
    sysctl --> globalKernel[GlobalKernelProtection]
    sysctl --> networkKernel[NetworkKernelProtection]
    globalKernel --> sysrqDisable[kernel_sysrq_disable]

    arr --> oss[OSS]
    oss --> display[DisplayManager]
    oss --> desktop[DesktopEnvironment]
    oss --> fstab[Fstab]
    oss --> grub[Grub]
    grub --> grubTimeout[grub_timeout]
    grub --> grubCmdline[grub_cmdline_linux]
    grub --> grubRecovery[grub_disable_recovery]

    arr --> net[NET]
    net --> ssh[Ssh]
    ssh --> sshPort[ssh_port]
    ssh --> sshMaxAuthTries[ssh_max_auth_tries]
    ssh --> sshRootLogin[ssh_root_login]
    ssh --> sshPubkeyAuth[ssh_pubkey_auth]

    arr --> firewall[FIREWALL]
    firewall --> blockRdp[block_rdp]
    firewall --> blockFtp[block_ftp]
    firewall --> customRules[custom_rules]
    firewall --> quarantineExceptions[incident_quarantine exceptions]
    firewall --> exclusiveControl[exclusive_firewall_control]

    arr --> identity[IDENTITY_ACCESS]
    identity --> pam[PAM]
    identity --> sssd[SSSD editor base]
    identity --> kerberos[KERBEROS editor base]
    identity --> nss[NSS editor base]
    identity -. abstract .-> composite[COMPOSITE]
    pam --> passwordMinLength[password_min_length]
    pam --> passwordMinClasses[password_min_classes]
    pam --> passwordHistoryDepth[password_history_depth]
    pam --> passwordHistoryRoot[password_history_enforce_for_root]
    pam --> failedAttempts[failed_authentication_attempts]
    pam --> countingPeriod[failed_authentication_counting_period]
    pam --> failedRoot[failed_authentication_enforce_for_root]
    pam --> unlockTime[failed_authentication_unlock_time]
    pam --> enableLockout[enable_authentication_lockout]
    pam --> enableHistory[enable_password_history]
    pam --> enableQuality[enable_password_quality]
    sssd --> offlineExpiration[sssd_offline_credentials_expiration]
    kerberos --> ticketLifetimePolicy[kerberos_ticket_lifetime]

    arr --> global[GLOBAL]
    global --> systemSettings[SystemSettings]
    systemSettings --> lang[lang]

    arr --> audit[AUDIT view=audit]
    audit --> auditLogging[logging]
    auditLogging --> logLevel[log_level]

    arr --> dc[DC view=device]
    dc --> dcRules[DeviceControl]

    dacSystemCommandLock --> map["PolicyRegistry<br/>module -> view + submodule -> policy -> object"]
    dacBlockSystemFiles --> map
    dacCustomMode --> map
    sudoEnvReset --> map
    sudoPassTries --> map
    sudoSecurePath --> map
    sudoTimeout --> map
    sudoRequireAuthentication --> map
    fsKernel --> map
    globalKernel --> map
    networkKernel --> map
    display --> map
    desktop --> map
    fstab --> fstabTmp[fstab_tmp_profile]
    fstab --> fstabVarTmp[fstab_var_tmp_profile]
    fstab --> fstabDevShm[fstab_dev_shm_profile]
    fstab --> fstabHome[fstab_home_profile]
    fstab --> fstabMedia[fstab_removable_media_profile]
    fstab --> fstabVarLog[fstab_var_log_secure_options]
    fstab --> fstabAudit[fstab_var_log_audit_secure_options]
    fstab --> fstabBoot[fstab_boot_profile]
    fstab --> fstabBootEfi[fstab_boot_efi_profile]
    fstab --> fstabSrv[fstab_srv_profile]
    fstab --> fstabOpt[fstab_opt_profile]
    fstabTmp --> map
    fstabVarTmp --> map
    fstabDevShm --> map
    fstabHome --> map
    fstabMedia --> map
    fstabVarLog --> map
    fstabAudit --> map
    fstabBoot --> map
    fstabBootEfi --> map
    fstabSrv --> map
    fstabOpt --> map
    sshPort --> map
    sshMaxAuthTries --> map
    sshRootLogin --> map
    sshPubkeyAuth --> map
    passwordMinLength --> map
    passwordMinClasses --> map
    passwordHistoryDepth --> map
    failedAttempts --> map
    unlockTime --> map
    lang --> map
    logLevel --> map
    dcRules --> map
```

`mode_and_owner_profiles` — desired-state controller каталога логических
объектов platform profile. TextEdit-значение `object=profile` хранится как
canonical JSON. Только явно перечисленные objects управляются: omitted object
не равен `object=system`, удаление object и DISABLE освобождают управление без
изменения текущих metadata. Каждый exposed object имеет явный `system`, а
`minimum`/`optimal`/`strict` существуют только при наличии подтверждённого
platform contract.

Metadata `Profile` и `PresenceRequirement` — независимые оси. Отсутствующий в
policy value object не управляется; `object=system` требует существования и
точного system metadata; `object=system_or_not_exists` допускает отсутствие,
но для существующего объекта применяет тот же точный system contract;
`strict_or_not_exists` аналогично использует обычный strict contract.
`_or_not_exists` подавляет только настоящий `ENOENT`: небезопасная topology,
broken/unknown symlink, неверный тип, ошибки доступа и postcondition остаются
failure. Variant доступен только для явно объявившего capability logical
object.

Fresh-install config не содержит `.value` для этой policy: unconfigured policy
использует generated catalog default (`system` либо
`system_or_not_exists`). Явно сохранённый `{}` остаётся пустым managed set, а
сохранённые mappings никогда не дополняются новыми objects автоматически.

`ModeAndOwner` выполняет `fstat`, `fchown`, `fchmod` и контрольный `fstat` через
один descriptor. После успешного `fchown` состояние перечитывается до решения о
необходимости `fchmod`, поскольку Linux может сбросить SUID/SGID при смене
владельца. Проверка режима учитывает маску `07777`, включая SUID, SGID и sticky
bit. Каждый executable (`df`, `chattr`, `arp`, `ip`) является отдельным logical
object. Каждый profile Mode_And_Owner — полный точный desired-state contract
owner/group/mode: и более строгий, и более слабый фактический mode не считается
соответствующим и исправляется до точного profile mode. Capability
`allowMissingVariant` задаётся положительным флагом непосредственно в source
catalog platform profile и без логической инверсии переносится в runtime
object; выбранный `PresenceRequirement` приходит из policy value. На Debian 12
и Debian 13 `sudoers` объявляет этот capability, поскольку `sudo` не является
обязательным platform component: generated default использует
`sudoers=system_or_not_exists`, но явно выбранный `sudoers=system` по-прежнему
требует существования файла. Этот вывод не распространяется автоматически на
Ubuntu и ALT.
Arbitrary user paths не принимаются.

ALT p11 дополнительно задаёт logical object `tcb_credentials` с typed TCB
topology: `/etc/tcb`, динамически обнаруживаемые
каталоги локальных учётных записей и известные credential files. Вся topology
сначала открывается descriptor-relative с `O_NOFOLLOW`, проверяется на
неизвестные объекты, symlink, hardlink и замену inode, и только затем
исправляется через закреплённые descriptors. Выбранный TCB profile также
применяется точно, включая обязательный для штатной TCB-семантики SGID каталога
учётной записи. Слепой recursive chmod не используется.

Обычный конечный объект открывается с `O_NOFOLLOW`. Platform profile может
задать для конкретного StaticPath contract точный список допустимых целей
symlink в самом policy path. Пустой список запрещает такой symlink. Относительная цель
разрешается от каталога policy path и лексически нормализуется. Сам symlink
закрепляется `O_PATH|O_NOFOLLOW`-дескриптором и читается через
`readlinkat(descriptor, "")`. Разрешённая абсолютная цель открывается от
дескриптора `/` через `openat2` с `RESOLVE_IN_ROOT`, `RESOLVE_NO_SYMLINKS` и
`RESOLVE_NO_MAGICLINKS`: промежуточные symlink в target namespace запрещены, а
все изменения относятся к одному открытому target inode. На ядре без
`openat2` profile-исключение отклоняется (fail closed), обычные пути продолжают
работать.

До возврата target descriptor имя policy symlink повторно сверяется по
`st_dev/st_ino`. Привилегированный конкурент всё ещё может переименовать его
после этой проверки; это может сделать namespace несоответствующим уже
применённому правилу, но не перенаправляет `fchown`/`fchmod` на иной inode:
операции остаются привязаны к предварительно проверенной allowlisted цели.
Presence semantics задаётся выбранным value logical object. Неожиданная цель
symlink, broken symlink, неверный object type и ошибки открытия fail closed; runtime failures
агрегируются, поэтому независимые objects всё равно проверяются.

Для `/etc/resolv.conf` platform profile различает static regular file и
provider-managed final symlink targets. Debian 12/13 разрешают три цели
`systemd-resolved`, `/run/NetworkManager/resolv.conf` и
`/run/resolvconf/resolv.conf`; Ubuntu 24.04/26.04 — те же цели
`systemd-resolved` и NetworkManager без resolvconf; ALT p11 — только
NetworkManager. Внутренний `/run/NetworkManager/no-stub-resolv.conf` и любые
иные цели не входят в allowlist. Каждая разрешённая provider-managed цель
несёт собственный compile-time DAC contract `owner:group mode`, а не наследует
метаданные логического правила: для runtime-файлов `systemd-resolved` это
`systemd-resolve:systemd-resolve 0644` (service unit запускается от
`User=systemd-resolve` и пишет файлы с `umask 0022`/`fchmod 0644`), для
package-owned `/usr/lib/systemd/resolv.conf` и runtime-файлов
NetworkManager/resolvconf — `root:root 0644`. Совпадение target path с
allowlist само по себе не означает compliance: метаданные открытой цели
проверяются всегда.

Static `/etc/resolv.conf` остаётся remediate-capable: если policy path открылся
как regular file, применяются эталонные owner/group/mode самого
`FileAccessRule`, включая исправление. Если policy path разрешился в
provider-managed final symlink target, ожидаемые owner/group/mode берутся из
target-specific contract этой цели, а не из `FileAccessRule`; target обязан
быть regular file. Provider-owned target остаётся validate-only: FIC проверяет
topology, тип объекта, owner/group и точный mode через уже закреплённый
descriptor, но при отклонении возвращает ошибку без `fchown` или `fchmod`:
lifecycle generated-файла принадлежит provider, поэтому FIC не вступает с ним
в цикл взаимных исправлений. Diagnostics при провале указывают логический
policy path, выбранную цель, expected/actual owner/group/mode и то, что цель
validate-only. Metadata всех provider targets валидируется fail-closed при
построении профиля: абсолютные нормализованные пути, непустые owner/group,
корректный mode, отсутствие дубликатов и известных провайдеров. ALT openresolv
пишет непосредственно в `/etc/resolv.conf` и обрабатывается как static
topology. Остальные ALT package-owned связи остаются обычными remediate
aliases: `/etc/sysctl.conf` → `/etc/sysctl.d/99-sysctl.conf` и `/etc/grub.cfg`
→ `/boot/grub/grub.cfg`. GRUB-политики редактируют regular file
`/etc/sysconfig/grub2`, а не symlink `/etc/default/grub`. На Debian/Ubuntu
GRUB-политики не редактируют shared `/etc/default/grub`: FIC владеет строгим
drop-in `/etc/default/grub.d/zzzz-fic.cfg` и fail closed при наличии более
позднего применимого `*.cfg`.

Для защищаемых системных команд исключений также нет;
пути merged-`/usr` с symlink-каталогами продолжают работать как обычные пути,
но symlink в последнем компоненте запрещён.

`ExclusivePidLock` открывает lock-файл с `O_CLOEXEC|O_NOFOLLOW`, а `FileStats`
получает close-on-exec duplicate этого descriptor. Поэтому коррекция метаданных,
`flock`, чтение/запись PID, `ftruncate` и `fsync` относятся к одному inode;
дубликат не забирает владение descriptor у lock-класса.

## 7. Работа GUI

```mermaid
flowchart TD
    start[fic-gui start] --> mainWindow[MainWindow]
    mainWindow --> localization[QLocalizationManager]
    localization --> ipcLoc[localization_bundle]

    mainWindow --> moduleService[PolicyService module_list]
    moduleService --> descriptors[ModuleDescriptor name + view]
    descriptors --> pageFactory[ModulePageFactory]
    pageFactory -->|standard| standardPage[StandardModulePage]
    pageFactory -->|device| devicePage[DeviceModulePage]
    pageFactory -->|audit| auditPage[AuditModulePage]
    pageFactory -->|unknown| protocolError[ошибка протокола]

    standardPage --> policyEditor[PolicyEditorWidget]
    devicePage --> policyEditor
    auditPage --> policyEditor
    policyEditor --> ipcPolicies[PolicyService policy_list]
    ipcPolicies --> edit[Пользователь меняет value или enabled]
    edit --> validateGui[validation by explicit validator metadata]
    validateGui --> action{Save или Save and apply}
    action --> setLoop{PolicyService saveChanges:<br/>для каждой политики}
    setLoop --> setIfNeeded{value configurable?}
    setIfNeeded -->|да| setValue[set_policy_value]
    setIfNeeded -->|нет| state
    setValue --> state[enable_policy или disable_policy]
    state --> saved{сохранение завершено?}
    saved -->|ошибка| saveError[показать daemon error;<br/>apply_module не вызывать]
    saved -->|успех, Save| saveSuccess[Configuration saved]
    saved -->|успех, Save and apply| applyModule[apply_module]
    applyModule --> applyResult[summary + results + diagnostics]

    devicePage --> deviceTree[DeviceTree]
    deviceTree --> deviceSock["/run/fic/fic-device.sock"]
    deviceSock --> devRevision[device_tree_revision every 5 seconds]
    deviceSock --> devSnapshot[device_tree_snapshot flat batch]
    deviceSock --> devGet[device_get]
    deviceSock --> devChildren[device_children]
    deviceSock --> devAttrs[device_attributes]
    deviceSock --> devEvents[device_events]
    deviceSock --> devControl[device_update_control_level / device_update_ignore_hierarchy / device_update_children_control / device_reset_control]

    devRevision --> changed{revision changed?}
    changed -->|no| keepTree[keep current tree]
    changed -->|yes| devChildren

    heavy[Expand All / history / global search or filter] --> devSnapshot
    devSnapshot --> localTree[local name, icon, hierarchy and filtering]
    manual[manual branch expansion] --> devChildren
    devChildren --> devAttrs

    devicePage --> attrList[DeviceAttributeList]
    attrList --> devAttrs

    auditPage --> logViewer[LogViewer / LogService]
    logViewer --> boot[boot_id]
    logViewer --> records[log_records pages<br/>opaque per-file cursor / limit до 500]
```

GUI не применяет политики к ОС напрямую. Он показывает данные, валидирует ввод на стороне интерфейса и затем отправляет изменения демону отдельными IPC-командами.
`ModuleView` хранится только в дескрипторе модуля и выбирает Qt-страницу; на
порядок или семантику применения политик он не влияет. `policy_list` не
дублирует `view`, но содержит метаданные, достаточные для стандартного
редактора. Будущий `fic-web` должен использовать тот же JSON API, не Qt-код и
не прямое чтение конфигов, device DB или лог-файлов.
Перед непустым сохранением `PolicyService` один раз обновляет `policy_list`.
Дополнительный массив `dependencies` каждого дескриптора содержит все объявленные
рёбра, включая выключенных владельцев: `module`, `submodule`, `policy`,
`strength` (`required` / `recommended`), `condition` (`always` /
`owner_value_equals` / `backend_requires_capability`), `value` и `active`.
`active` — результат существующего daemon condition evaluator для текущего
состояния. GUI пересчитывает только `owner_value_equals`, если пользователь
меняет значение владельца; backend capabilities определяет демон.
Существующее поле `required_dependencies` сохраняет прежнюю семантику.

Обе кнопки редактора используют общий план отдельных IPC-операций. Стабильная
топологическая сортировка предпочитает отключения, затем значения/уровни
нарушения, затем включения. Required-рёбра обеспечивают включение зависимости
раньше владельца и отключение владельца раньше зависимости/изменения её значения.
Изменение значения включённого владельца может сначала освободить условную
зависимость либо потребовать предварительного включения новой зависимости.
Recommended-рёбра задают только предпочтения порядка; конфликтующее предпочтение
пропускается. План не добавляет изменений вне пользовательского набора.
После первой ошибки команды прекращаются без rollback; `apply_module`
отправляется только после успешного сохранения по кнопке «Сохранить и применить».
Промежуточный reconciliation и daemon execution planner не меняются.
Это не транзакция и не исправление несогласованного начального состояния;
метаданные capabilities — снимок перед сохранением, а реальные ошибки и
конкурентные изменения по-прежнему проверяет демон при каждой команде.

Логи загружаются страницами не более 500 записей и 768 КиБ; GUI передаёт
непрозрачный token `next_cursor`, пока `has_more` остается истинным. Daemon
держит в ограниченном cursor store отдельные inode- и byte-позиции каждого
файла, а wire token имеет фиксированный размер. Поэтому порядок обхода и append
в соседний файл не меняют уже прочитанные позиции и не увеличивают следующий
IPC request. Новый файл начинается с offset 0; offset продвигается только после
полностью завершённой `\n` записи. Смена inode, исчезновение или усечение
известного файла, а также утрата token после рестарта или eviction требуют
полной перезагрузки модели через `reload_required`. IPC-команды `boot_id` и
`log_records` не пишут audit-записи, потому что LogViewer использует их как
polling/read path.

## 8. Сбор и отображение устройств

```mermaid
flowchart TD
    event{Источник запуска} -->|udev rule| udevEnv[ACTION / DEVPATH / SUBSYSTEM]
    event -->|systemd service| staticRun[fic-dick cpu_board_memory]

    udevEnv --> generatedRules[99-fic-devices.rules]
    generatedRules --> decision[ALLOW / DENY]
    decision -->|DENY| sysfs[fic-dick enforce / sysfs]
    decision --> ficDickUdev[fic-dick udev]
    ficDickUdev --> eventSocket[device event datagram]
    eventSocket --> initDb[DB.initializeDatabase]
    initDb --> action{ACTION}

    action -->|add/change| validateUdev[check_devpath]
    validateUdev --> collectorFactory[create_collector_for_subsystem]
    collectorFactory --> usb[USBInfoCollector]
    collectorFactory --> usbmisc[UDEVInfoCollector for usbmisc]
    collectorFactory --> block[BlockInfoCollector]
    collectorFactory --> pci[PCIInfoCollector]
    collectorFactory --> generic[UDEVInfoCollector]

    usb --> createDevice[create_device_config]
    usbmisc --> createDevice
    block --> createDevice
    pci --> createDevice
    generic --> createDevice

    createDevice --> collectParams[collect udev params]
    collectParams --> hash[SHA256 hash from control params]
    hash --> parent[find or create parent device]
    parent --> upsert[update existing / convert virtual / add new]
    upsert --> writeDb[(devices.db)]

    action -->|remove| safeRemove[safe_remove_device]
    safeRemove --> writeDb

    staticRun --> cpu[CPUInfoCollector]
    staticRun --> board[BoardInfoCollector]
    staticRun --> memory[MemoryInfoCollector]
    cpu --> processDevice[InfoCollector.process_device]
    board --> processDevice
    memory --> processDevice
    processDevice --> writeDb

    writeDb --> daemonDeviceApi[fic device API]
    daemonDeviceApi --> guiTree[fic-gui DeviceTree]
```

## 9. Хранилища данных

Production-значения путей задаются один раз в
`cmake/FicInstallLayout.cmake`. На этапе конфигурации CMake из них создаются
типизированные C++ defaults для `fic-core`/`fic-ipc`, а также systemd,
tmpfiles, udev и XDG-шаблоны. Исполняемые компоненты инициализируют неизменяемый
контекст путей при старте; общий слой базы устройств получает `DBOptions`
явно и поэтому не знает о layout продукта.

Это не единый `FIC_ROOT`: config, logs, static data и runtime socket
остаются независимыми семантическими путями. Такой контракт позволяет менять
профиль установки через CMake без строковых замен в C++ или service-файлах.
Deb/RPM staging устанавливает именованные CMake-компоненты (`fic`, `fic-dick`,
`fic-cli`, `fic-session-agent`, `fic-gui`) и не копирует эти файлы повторно из
дерева исходников.

Версии product, IPC, конфигураций и SQLite независимы; точные значения
генерируются `fic-common/fic-version`. Schema 1 является первой поддерживаемой
схемой конфигурации и device DB. Package lifecycle останавливает сервисы,
создаёт только отсутствующие конфиги и отсутствующую/пустую БД непосредственно
в schema 1, строго проверяет оба состояния и только затем синхронизирует trust и
запускает сервисы. Существующее несовместимое состояние не изменяется. Полный
контракт описан в `docs/upgrade-contract.md`.

```mermaid
flowchart LR
    stop[stop active services] --> ensure[ensure missing working configs]
    ensure --> initDb[initialize absent or empty DB as schema 1]
    initDb --> verifyConfig[strict config schema 1 check]
    verifyConfig --> verifyDb[strict DB schema 1 and integrity check]
    verifyDb --> trust[verified trust sync]
    trust --> start[start and health-check daemons]
```

```mermaid
flowchart LR
    daemon[fic daemon]
    dick[fic-dick]
    gui[fic-gui]

    config["/opt/fic/config<br/>конфиги модулей и политик"]
    defaults["/opt/fic/share/default-config<br/>неизменяемые package defaults"]
    lang["/opt/fic/lang<br/>локализация"]
    logs["/opt/fic/log<br/>логи по boot_id и категории"]
    lockstatus["/opt/fic/lockstatus<br/>0 или 1"]
    db["/opt/fic/db/devices.db<br/>desired policy, runtime inventory, события"]
    rules["/etc/udev/rules.d/99-fic-devices.rules<br/>active compiled policy"]
    proc["/proc/sys/kernel/random/boot_id"]

    daemon --> config
    defaults -->|ensure-config| config
    daemon --> lang
    daemon --> logs
    daemon --> lockstatus
    daemon --> proc

    dick --> db
    dick --> rules
    dick --> proc
    gui -->|только через daemon API| daemon
```

Production IPC использует профиль `ProductionAdmin`: реальный (не symlink)
runtime-каталог `root:root 0755` и сокет `root:fic 0660`. Группа `fic` может
подключаться к сокету, но не может удалить или подменить его имя в runtime-
каталоге. Явный `--socket` включает
профиль разработки с сокетом `0600`; этот режим не ослабляет production path.
Установленное дерево `/opt/fic` отделено от этой модели: оно принадлежит
`root:fic`, но группа имеет только read/traverse/execute (`2750` для каталогов,
`0640` для обычных файлов и `0750` для `/opt/fic/bin`). Член группы может
читать конфигурацию и БД для диагностики, но клиентские изменения по-прежнему
выполняются только через daemon API.
# Desktop-session reconciliation contract

DE/DM scope apply validates configured intent only; dependent screenlock_timeout
and disable_autologin invoke physical reconciliation. Administrative scope save
and subsequent internal submodule apply have separate saved/applied results.
Committed global scope proves system resources, not all user sessions. KDE/XFCE
native apply is SessionOnly with no journal/rollback; scope exclusion preserves
user values. Media-control disable is NotEnrolled. KConfig Kiosk, XFCE global
locking and user ownership markers are not used. FLY proves persistent theme.master
but reports live runtime NOT_VERIFIED. DM always enrolls its own autologin block,
even for already disabled administrator configuration; release removes only it.

`controlled_desktop_environments` is an explicit typed administrative scope;
an empty value is `UNCONFIGURED`. It is never derived from installed packages,
desktop files, or the platform profile. For an ordinary DE policy, a desktop
outside the scope and an unclassifiable session are ignored and do not affect
apply success, while a controlled desktop without a required backend is
`Unsupported` and fails. The fixed
`absence_of_uncontrolled_desktop_environments` policy checks the full current
graphical-session inventory and fails closed for unknown or uncontrolled DEs.

Session-aware policies are discovered through a `PolicyRegistry` capability
index. After its context socket starts listening, `fic-session-agent` submits
only `session_ready(session_id)` to the separate unprivileged event socket.
The hint contains no PID, desktop, display, or policy data. The daemon obtains
the peer UID, validates the session through logind, queries the existing agent
socket, classifies the DE, coalesces the bounded work item, acknowledges
scheduling, and performs targeted reconciliation outside ingress handling.
After accepting a nonblocking client connection, ingress waits for its single
packet only for a bounded interval. A client which connects before sending is
therefore handled without a false `EAGAIN` rejection, while a silent or closed
peer cannot block the daemon indefinitely.

The session_ready worker executes the new session plus inventory compliance
through a targeted planner executor and reports one aggregate summary to the
common PolicyIncidentReporter. Required failures retain the dependent's own
severity; runtime warnings remain WARN-only. See
[the session-ready incident contract](graphical-scope-transactions.md#new-session-incident-reporting).

Controlled GNOME and FLY `screenlock_timeout` are `MandatoryGlobal`; KDE and
XFCE screen-lock handling and KDE media-control are `SessionOnly`.
`GnomeSystemBackend` is registered as backend `"gnome"` with typed identity
`Gnome`. It maintains FIC's dconf keyfile
`/etc/dconf/db/fic.d/99-fic.conf`, locks in `fic.d/locks/99-fic`, and inserts
`system-db:fic` as the highest-priority system database without replacing the
administrator profile. The profile parser supports the documented dconf source
types (`user-db:`, `service-db:`, `system-db:`, `file-db:`) with whitespace and
inline `#` comments while preserving foreign administrator lines byte-for-byte;
non-writable-first, unknown-source, and duplicate-`system-db:fic` profiles fail
closed. FIC key/lock changes carry exact journal-backed inverse deltas and
are safely released on disable or exclusion, preserving foreign settings. `DesktopSystemBackend` is the sole global
enforcement path; policies only contribute requirements. Normal apply and
targeted `session_ready` invoke the same reconciler before session convergence.
Once authoritative
global state is verified, a runtime convergence failure is a warning;
`SessionOnly` runtime failure, unsupported scope, or global verification
failure is an error. Runtime compliance diagnostics do not change historical
apply results.

Future system backends plug into `DesktopGlobalConfigReconciler`. Physical
identity is `(backend, setting)`; equal values merge transient policy-owner
metadata, while conflicting values fail Stage A before any backend mutation.
Contributions carry an explicit desktop association. Each
`DesktopSystemBackend` is bound to one canonical `DesktopEnvironmentKind`
through its typed `desktop()` identity, and a global contribution is valid
only when its explicit desktop matches the registered backend's typed
desktop identity. Stage A also rejects a
`MandatoryGlobal` policy/desktop without requirement coverage and rejects an
authoritative contribution for a `SessionOnly` desktop.
After validation, each backend with active requirements independently ensures
their values and verifies effective protected system state. Backend failures are
aggregated into a structured report containing backend and policy/desktop
results. Policy compliance depends only on its relevant backends, so unrelated
failures do not block its runtime convergence. The overall full-pass result
still fails if a relevant backend failed. Physical owner sets persist in
MutationJournal. Missing global requirements trigger ownership-safe release;
SessionOnly exclusion stops enforcement and leaves user settings unchanged.
See [graphical-scope-transactions.md](graphical-scope-transactions.md).
GNOME verification runs `dconf update` when source or compiled state needs it,
then requires exact `gsettings get` values and `gsettings writable=false` for
all four screen-lock keys — `idle-delay`, `lock-enabled`, `lock-delay`, and
`lockdown/disable-lock-screen=false` — under an explicit FIC profile. Without
`disable-lock-screen=false` GNOME Shell may refuse to lock the screen at all,
so the fourth key is part of the effective screen-lock proof. The proof also
covers filesystem accessibility: FIC-created dconf directories are explicitly
forced to `0755` (fd-based `fchmod`) so the `fic.service UMask=0027` never
produces `0750` public dconf directories; `dconf update` runs with an isolated
child umask `0022` via `ProcessOptions::childUmask` (the parent umask is never
touched); every component of the foreign ancestor chain from the trusted root
through the profile and compiled-database parents is validated (trusted owner,
no group/world write, other-execute) and never re-permissioned — an
inaccessible foreign ancestor fails closed (`0751` is sufficient, `0750` is
not); a raced `mkdirat(...)=EEXIST` is likewise treated only as existing
foreign state; and the profile plus compiled `/etc/dconf/db/fic`
must stay world-readable regular root-owned files, so root-only `gsettings`
success cannot mask state that ordinary desktop users cannot read. Existing sessions may
need relogin to load a newly changed profile, so their separate session-runtime
convergence (which also enforces `disable-lock-screen=false`) remains best
effort. Exact inverse release, provenance and crash recovery are described in
[graphical-scope-transactions.md](graphical-scope-transactions.md).

`FlySystemBackend` is registered as backend `"fly"` with typed identity `Fly`.
It securely merge-updates and verifies the authoritative
`/usr/share/fly-wm/theme.master/themerc` `[Variables]` value
`ScreenSaverDelay=N*60`. `ScreenSaver` and `ScreenSaverDBUS` select/configure
the administrator's locker implementation and remain unmanaged. The full
trusted ancestor chain and file are checked
without following symlinks; writes use an fd-relative atomic replace and
directory fsync. Missing `theme.master` fails closed and is never created by
FIC. The session `FlyBackend` only invokes `fly-wmfunc` under the session
identity to update only `ScreenSaverDelay`; it neither reads nor writes the user's
`~/.fly/theme/current.themerc`, and user state is not part of global proof.

XFCE remains `SessionOnly`. Xfconf Kiosk Mode is not a security-authoritative
boundary for FIC because an ordinary user can prepend a writable system-config
directory through the session's `XDG_CONFIG_DIRS`. Reconciliation therefore
uses the real session `xfconfd`, verifies the seven `xfce4-screensaver`
properties including `/saver/fullscreen-inhibit=false`, and requires a live
`xfce4-screensaver` before and after convergence. Liveness is queried through
`xfce4-screensaver-command --query`; FIC neither scans processes nor starts the
locker.

KDE remains `SessionOnly` and publishes no global requirements. FIC applies
`screenlock_timeout` directly to each discovered Plasma session through
`KdeScreenLockTimeoutHandler` and `KdeBackend`, using the installed
`kreadconfig5/6` and `kwriteconfig5/6` tools. Convergence reads the five values,
writes only if needed, always calls
`org.kde.screensaver.configure` on the captured unique D-Bus owner, then
performs final file readback. KConfig commands inherit only the captured
locker's `HOME`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, and `KDE_SKIP_KDERC`
presence/value state; D-Bus address, executable paths and credentials remain
daemon-controlled. The reload
failure is fatal for this `SessionOnly` reconciliation. File readback does not
prove the timeout cached by KScreenLocker because it exposes no corresponding
runtime-state read API. FIC does not claim machine-wide immutable KConfig
authority, and the headless daemon has no link-time KDE framework dependency.

## Pre-Login Gate

```mermaid
flowchart TD
    transaction[systemd DM start transaction] --> gate[fic-prelogin oneshot]
    transaction --> dm[Stock Display Manager waits for gate]
    daemon[fic.service: first apply and startup lifecycle] --> ipc[Verified read-only prelogin_status]
    progress[systemd progress: display only] --> gate
    ipc --> gate
    gate --> frontend[Unprivileged Qt EGLFS KMS on seat0]
    frontend --> release[Manual or verified auto handoff: Qt reap and cgroup proof]
    gate --> release
    release --> exit[Successful gate exit]
    exit --> dm
    dm --> pam[pam_fic_access: independent account decision]
```

Gate не изменяет policy/IncidentStateStore/PAM и не запускает DM напрямую.
`READY=1` служит lifecycle notification, не доказательством first apply.
Authoritative contract и recovery: [Pre-Login Gate](../fic-prelogin/README.md).
