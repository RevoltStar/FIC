"""Shared loopback OpenLDAP fixture for the Debian SSSD experiments."""
from pathlib import Path


def configuration(fixture, schema, module, admin_password, runtime=None):
    includes = "".join(f"include {schema/name}.schema\n" for name in ("core", "cosine", "inetorgperson", "nis"))
    if module:
        includes += f"moduleload {module}\n"
    runtime = runtime or fixture
    return includes + f"""pidfile {runtime}/slapd.pid
argsfile {runtime}/slapd.args
TLSCertificateFile {fixture}/cert.pem
TLSCertificateKeyFile {fixture}/key.pem
TLSCACertificateFile {fixture}/cert.pem
database mdb
maxsize 10485760
suffix dc=example,dc=test
rootdn cn=admin,dc=example,dc=test
rootpw {admin_password}
directory {fixture}/db
access to attrs=userPassword by self write by anonymous auth by * none
access to * by * read
"""


def records(password, home="/nonexistent", shell="/bin/sh"):
    return f"""dn: dc=example,dc=test
objectClass: top
objectClass: domain
dc: example

dn: uid=research,dc=example,dc=test
objectClass: inetOrgPerson
objectClass: posixAccount
cn: Research Fixture
sn: Fixture
uid: research
uidNumber: 160001
gidNumber: 160001
homeDirectory: {home}
loginShell: {shell}
userPassword: {password}

dn: cn=research,dc=example,dc=test
objectClass: posixGroup
cn: research
gidNumber: 160001
memberUid: research
"""


def certificate_command(fixture):
    fixture = Path(fixture)
    return ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(fixture/"key.pem"), "-out", str(fixture/"cert.pem"),
            "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]
