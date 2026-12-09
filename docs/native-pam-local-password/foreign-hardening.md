# Foreign Quality и Foreign History

Исходный snapshot `5baee10047c67c624e9ca01e9e4a5d6463093c81`.
Production hardening `14587bf60c08f3d38bb0adbcee4c3c564946b015`.
В Debian 13 Podman с LDAP и SSSD production C2 принял выбранный
штатный `pam_pwquality.so retry=3` как Quality, а production policy
записала `minlen = 17` в общий `pwquality.conf`.
[Протокол исходного поведения](evidence/foreign-hardening/debian13-baseline.txt).

## Допуск и владение

* При обычном apply и reapply проверяются существующие effective auth
  stacks из platform profile. Провайдеры `pam_sss`, `pam_winbind`,
  `pam_ldap` и `pam_krb5` учитываются и в include/substack. Ошибка
  сборки любого из проверяемых стеков исключает положительный proof.
  Это проверка PAM-конфигурации. Членство в домене и доступность
  провайдеров лежат вне её модели.
* Внешний provider без local-only допустим при отсутствии перечисленных
  модулей в проверенных графах. Для mixed scope Quality должна иметь
  эффективный `local_users_only` из штатной конфигурации или argv либо
  доказанный локальный PAM route. При выключенной FIC Quality внешний
  Quality может обеспечивать токен для FIC History Consumer.
* ForeignHistory поддерживается как единственный прямой
  `pam_pwhistory use_authtok` с control flag `requisite` в `common-password`
  за существующим штатным Quality producer. В mixed scope Rule G требует доказанный
  локальный subject до исполнения History. Совместное применение с
  FIC Quality возможно, когда тот же внешний Quality независимо
  удовлетворяет её требованиям. Foreign History в роли первоначального
  producer и добавление FIC Quality перед самостоятельным Foreign
  History остаются за пределами поддержанной топологии.
  `requisite` требуется и без доменного провайдера, и в mixed scope.
  С `required` стек может продолжиться после ошибки History, а анализ
  успешных путей не доказывает, что последующие модули не изменят пароль
  физически на пути с итоговой ошибкой PAM.
* Допуск внешнего провайдера не создаёт ownership профиля. Параметры
  изменяются только штатным writer при доказанном provider config.
  Для чужих argv FIC отказывает. В Debian 13 проверена запись
  `remember = 7` через реальную policy. C2 coordinator, схемы
  MutationJournal и канонические History slots сохранены.
* Символическая дедупликация сравнивает все поля Evidence. Контрольный
  запуск без восьми исправленных сравнений потерял путь с одинаковым
  итоговым PAM status и отличавшимся доказательством доменного password
  provider. [Отрицательный контроль](evidence/foreign-hardening/f3-negative-ctest.txt).

## Debian 13 Podman

| Проверка | Результат |
|---|---|
| Stock Quality без domain auth | Activation и параметр `minlen=17` прошли |
| Та же конфигурация после появления SSSD | Reapply, параметр и совместный apply с History отклонены. PAM-файлы, slots, выбор профилей и параметры сохранились |
| Stock Quality без local-only, включена только FIC History | `ForeignQualityPlusFicHistory` прошла через production activation |
| Stock Quality с `local_users_only` в provider config | Activation и `minlen=18` прошли. Слабый локальный пароль отклонён, доменная смена прошла |
| Внешняя обязательная History при отсутствии domain auth | Activation прошла |
| Внешняя History после появления SSSD, без gate или с optional control | Reapply отклонён до изменений |
| Внешняя History с local gate | Activation и `remember=7` прошли. Local reuse отклонён, доменная смена прошла, локальное History-хранилище сохранилось при доменной операции |
| Обе внешние политики с доказанным local-only | Обе production activation прошли, присоединённых FIC slots нет |
| Release внешних профилей | У C2 нет созданных FIC profile records. DISABLE и проверка rollback оставили внешний password stack побайтно прежним |

Доменная смена подтверждена StartTLS bind новым паролем и отказом
со старым. Проверка повторного использования доменного пароля
относится к внешней Quality и LDAP policy. Для ForeignHistory
измерены нормальная смена и отсутствие записи в локальной History.
[Quality evidence](evidence/foreign-hardening/foreign-quality-scope/)
и [History evidence](evidence/foreign-hardening/foreign-history-scope/).

В отдельных сценариях прошли History-only, Quality-only, joint,
ForeignQuality + FIC History и переключения HistoryInitial ↔ Consumer
с реальными локальными и доменными сменами пароля и release.
Тестовые контейнеры, сети и volumes удалены.
[LDAP regression](evidence/foreign-hardening/debian13-ldap-regression.txt)
и [cleanup](evidence/foreign-hardening/cleanup.txt).

## Сборки и целевые регрессии

| Профиль | Сборка daemon | CTest |
|---|---|---|
| Debian 13 | PASS, сборка Debian 13 profile и функциональный прогон в Debian 13 Podman | 10 PASS, включая activation, analyzer, C2, release, PAM dependency и deterministic MFA |
| Debian 12 | PASS, нативный контейнер | 5 PASS |
| Ubuntu 24.04 | PASS, нативный контейнер | 5 PASS |
| Ubuntu 26.04 | PASS, нативный контейнер | 5 PASS |
| ALT p11 | PASS, ALT target profile | 4 PASS, включая ALT History и faillock |

[Хеши daemon и вывод CTest](evidence/foreign-hardening/).
Профили остальных платформ проверены целевыми тестами, без повторного
LDAP-прогона. Для Winbind, LDAP и Kerberos проверено обнаружение в
эффективном auth graph. Native-функциональный прогон использовал SSSD LDAP.
