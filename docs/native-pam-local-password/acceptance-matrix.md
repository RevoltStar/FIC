# Приёмка local-only password policies

| Платформа | Production DEB build | Local History + Quality | Domain LDAP/SSSD | C2 transitions | Release |
|---|---|---|---|---|---|
| Debian 13 | В работе | PASS, реальные passwd и PAM login | PASS, реальный SSSD и StartTLS bind | PASS, production coordinator | DISABLE PASS, native DEB remove/purge в работе |
| Debian 12 | В работе | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| Ubuntu 24.04 | В работе | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| Ubuntu 26.04 | В работе | NOT_TESTED | NOT_TESTED | NOT_TESTED | NOT_TESTED |
| ALT p11 | NOT_TESTED | Production topology прежняя, regression pending | NOT_TESTED | ALT topology прежняя | NOT_TESTED |

Debian 13 Podman проверен с production wiring driver, собранным на Ubuntu
для target profile Debian 13 и проверенным на ABI в контейнере. Реальные
PAM/SSSD пакеты, passwd и LDAP работали внутри изолированных контейнеров.
Для каждого сценария отдельно удалены контейнеры, network и volume.
Это не тест установки production DEB или systemd lifecycle.
[Debian 13 evidence](evidence/debian13/)
