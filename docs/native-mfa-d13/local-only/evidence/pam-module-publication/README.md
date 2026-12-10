# Проверка публикации PAM-модулей

Debian 13.8 VM `192.168.1.134`. Native DEB с изменением собраны как
`0.0.0~pammap.1`. На VM использованы штатные LDAP с StartTLS, SSSD и
Production MFA coordinator. Временный frontend к coordinator привязан
к имени VM и к наличию сохранённого baseline. Сценарий исходного
ENABLE выполнен с прежними реализациями SSH adapter, mount support и
Activator из `6827505b025861d116bc2084abf2fca6fcb371e4` в той же
обвязке и с соответствующими остальными объектами.

## Проверка на VM

| Путь | Все вызовы sudo | Внутри публикации PAM | Отказы внутри |
|---|---:|---:|---:|
| Прежний ENABLE | 1124 | 98 | 98 |
| Исправленный ENABLE | 903 | 74 | 0 |
| Исправленный reapply | 782 | 48 | 0 |
| Исправленный DISABLE | 872 | 45 | 0 |

Перед и после каждого `sudo -n /usr/bin/true` обвязка читала mountinfo.
В зачёт интервала шли вызовы, у которых видимый mount каталога модулей
имел одинаковый ID до и после. Прежний вариант дал ещё два отказа
на границах интервала. Исправленная версия прошла все 2557 вызовов.
При scoped поиске сообщений о загрузке модулей в журнале исправленного
прогона совпадений не было.

Проверены отдельные SSH-подключения с локальными password и OTP и с
доменным паролем, после reapply проверки повторены. Открытое SSH-соединение
пережило reapply. Перед штатным DISABLE тестовый клиент отключён, после
DISABLE оба маршрута прошли обычный password-only login. После исправленного
прогона PAM/NSS/SSH совпали с исходными байтами, остаточных mounts не было.

Прежний контрольный прогон подтвердил ошибки загрузки с `noexec`.
Во время его последующего release произошёл `EBUSY` при обычном
снятии module bind. Статус корректно остался `CleanupFailed`. Это отдельный
случай занятого mount, который исправление атрибутов не устраняет.

- [Прежний вариант](baseline-vm.txt)
- [Исправленный вариант](fixed-vm.txt)

## Тесты

- Debian 13 profile. Сборка daemon, DEB и целевых тестов прошла.
  `verified_config_service_tests`, `ssh_verified_activation_tests`,
  `sssd_verified_activation_tests`, `ssh_mfa_dependency_tests`,
  `d13_mfa_ssh_stage_tests` и `openssh_native_harness_contract` прошли.
- Activator unit suite прошёл также на build profiles Debian 12,
  Ubuntu 24.04, Ubuntu 26.04 и ALT p11. Эти запуски проверяли
  платформенные профили сборки.
- Native Activator подтвердил `dlopen` штатного `pam_unix.so` при
  executable publication, прежний отказ при `noexec`, отказ при
  подмене флагов и сохранение административного `noexec`. Общий
  прогон остановился после 181 PASS на `remove foreign env overlay`.
  Исходный HEAD в таком же стенде остановился там же после 179 PASS.
- Штатный OpenSSH native harness дошёл до сценария foreign cleanup.
  Активатор сохранил подставленный mount и вернул `CleanupFailed`.
  Тестовая административная очистка завершилась `fixture foreign cleanup`.
  Полный harness PASS не получен.

## Сравнение mount guarantees

| Ресурс | Прежний mount | Исправленный mount |
|---|---|---|
| Configuration data | `ro,nosuid,nodev,noexec` | `ro,nosuid,nodev,noexec` |
| PAM module roots | `ro,nosuid,nodev,noexec` | `ro,nosuid,nodev` |
| Backing superblock | `ro` | `ro` |
| Проверка mountinfo | Mount identity и два уровня `ro` | Дополнительно обязательные `nosuid,nodev` и ожидаемый `noexec` |

Snapshot budget, SHA-256, metadata, source identity, propagation, observer и
контракт штатного cleanup сохранены. Система снимает временный mount
обычным unmount и может вернуть `CleanupFailed`, если mount остаётся
занят. Это различимо с успешной публикацией или подтверждением READY.

После исходного прогона остаточный bind снят обычным unmount. Тестовые
FIC-owned PAM slots выведены из штатного каталога на сверенном baseline;
для package detach использован штатный нейтральный slot. Emergency purge
подтвердил остановку writers и отсутствие PAM references. Исходный пакетный
состав, PAM/NSS/SSH и `dpkg --audit` проверены после удаления.
[Итог восстановления VM](recovery-vm.txt).
