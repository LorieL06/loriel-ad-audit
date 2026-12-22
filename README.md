<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-ad-audit

[![CI](https://github.com/LorieL06/loriel-ad-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-ad-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)

`ad-audit` looks at an Active Directory domain and lists the settings that attackers usually
abuse first: Kerberoastable and AS-REP roastable accounts, risky delegation, an old krbtgt
password, forgotten admins and so on. Every finding has a severity, a short fix and, where it
fits, a MITRE ATT&CK technique.

It works offline on an LDIF or JSON export (including plain `Get-ADUser ... | ConvertTo-Json`
output), or live against a domain controller over LDAPS with a read-only connection.

## What it checks

| ID | Check | Default severity | ATT&CK |
|---|---|---|---|
| ADA-001 | Kerberoastable user (user with a `servicePrincipalName`) | high, critical if privileged | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) |
| ADA-002 | AS-REP roastable (`DONT_REQ_PREAUTH`) | high, critical if privileged | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) |
| ADA-003 | Password never expires | medium, high for admins | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADA-004 | Password not required (`PASSWD_NOTREQD`) | high | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADA-005 | Reversible password encryption | high | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) |
| ADA-006 | Stale enabled account (`lastLogonTimestamp` older than N days) | low | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADA-007 | Stale password (`pwdLastSet` older than N days) | low, medium for admins | [T1078.002](https://attack.mitre.org/techniques/T1078/002/) |
| ADA-008 | Member of a privileged group, nested membership resolved | info | - |
| ADA-009 | Admin not marked sensitive and/or not in Protected Users | medium | [T1558](https://attack.mitre.org/techniques/T1558/) |
| ADA-010 | Unconstrained delegation on a non-DC account | high | [T1558](https://attack.mitre.org/techniques/T1558/) |
| ADA-011 | Constrained delegation with protocol transition | high, critical if it targets a DC | [T1558](https://attack.mitre.org/techniques/T1558/) |
| ADA-012 | krbtgt password older than N days | high | [T1558.001](https://attack.mitre.org/techniques/T1558/001/) |
| ADA-013 | `adminCount=1` but no longer in a protected group | low | [T1098](https://attack.mitre.org/techniques/T1098/) |
| ADA-014 | Disabled account still in a privileged group | medium | [T1098](https://attack.mitre.org/techniques/T1098/) |
| ADA-015 | Legacy Windows version on an enabled computer | low to high by version | [T1210](https://attack.mitre.org/techniques/T1210/) |

Privileged groups are Domain Admins, Enterprise Admins, Schema Admins, Administrators,
Account Operators and Backup Operators. They are matched by SID (RID 512/518/519 and
S-1-5-32-544/548/551) so renamed or localized groups still count, with the English name as a
fallback when the export has no SIDs. Group nesting is followed through `member`, `memberOf`
and `primaryGroupID`, and membership loops (A in B, B in A) are handled.

`userAccountControl` is decoded into its flag names, and times are accepted as Windows
FILETIME, LDAP generalized time, ISO 8601 or PowerShell's `/Date(...)/` format.

## Quick start

```bash
git clone https://github.com/LorieL06/loriel-ad-audit.git
cd loriel-ad-audit
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

ad-audit checks
ad-audit scan -i samples/corp-example.ldif --as-of 2026-12-22
ad-audit scan -i samples/powershell -f md -o report.md
ad-audit scan -i export.json -f json --fail-on critical
```

`samples/` holds a made-up `corp.example` domain in three shapes (LDIF, the native JSON
schema and PowerShell output). It triggers every check and also has clean accounts. All three
give the same findings, which the tests check. `scripts/make_samples.py` rebuilds them.

Useful options:

| Option | Meaning |
|---|---|
| `-f table\|json\|md` | terminal table, JSON for scripts/SIEM, Markdown report |
| `--fail-on high` | exit code 1 if a finding at or above this severity exists (`never` to disable) |
| `--min-severity medium` | hide lower findings in the output (the score still counts them) |
| `--only ADA-001,ADA-002` / `--skip ADA-008` | pick checks |
| `--stale-days 90` `--password-age-days 365` `--krbtgt-days 180` | thresholds |
| `--as-of 2026-12-22` | measure ages from a fixed date, handy for old exports |

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` bad input or usage.

## Sample output

Real output of `ad-audit scan -i samples/corp-example.ldif --as-of 2026-12-22`:

```text
SEVERITY  CHECK    ATT&CK     OBJECT          DETAIL
--------  -------  ---------  --------------  ----------------------------------------------------------------
CRITICAL  ADA-001  T1558.003  svc.backup      SPN: backupagent/bkp01.corp.example; privileged: Backup Opera...
CRITICAL  ADA-011  T1558      svc.web         can impersonate users to cifs/dc01.corp.example, cifs/DC01; t...
HIGH      ADA-001  T1558.003  svc.sql         SPN: MSSQLSvc/sql01.corp.example:1433, MSSQLSvc/sql01.corp.ex...
HIGH      ADA-001  T1558.003  svc.web         SPN: HTTP/intranet.corp.example
HIGH      ADA-002  T1558.004  legacy.scanner  pre-auth disabled
HIGH      ADA-003  T1078.002  Administrator   admin account (Administrators, Domain Admins, Schema Admins)
HIGH      ADA-003  T1078.002  svc.backup      admin account (Backup Operators)
HIGH      ADA-004  T1078.002  temp.intern     PASSWD_NOTREQD
HIGH      ADA-005  T1003.006  app.reporting   ENCRYPTED_TEXT_PWD_ALLOWED
HIGH      ADA-010  T1558      APP02$          computer trusted for unconstrained delegation
HIGH      ADA-010  T1558      svc.monitor     user trusted for unconstrained delegation
HIGH      ADA-012  T1558.001  krbtgt          password set 1383 days ago (2023-03-09)
HIGH      ADA-015  T1210      FILE-OLD$       Windows Server 2008 R2 Standard
HIGH      ADA-015  T1210      WS-0099$        Windows 7 Professional
MEDIUM    ADA-003  T1078.002  svc.sql         DONT_EXPIRE_PASSWORD
MEDIUM    ADA-007  T1078.002  Administrator   password set 609 days ago (2025-04-21)
MEDIUM    ADA-007  T1078.002  svc.backup      password set 799 days ago (2024-10-13)
MEDIUM    ADA-009  T1558      adm.akoc        not marked sensitive, not in Protected Users
MEDIUM    ADA-009  T1558      adm.eaydin      not in Protected Users
MEDIUM    ADA-009  T1558      Administrator   not marked sensitive, not in Protected Users
MEDIUM    ADA-009  T1558      help.desk1      not marked sensitive, not in Protected Users
MEDIUM    ADA-009  T1558      ops.bsen        not marked sensitive, not in Protected Users
MEDIUM    ADA-009  T1558      svc.backup      not marked sensitive, not in Protected Users
MEDIUM    ADA-014  T1098      adm.old         Domain Admins, Administrators
MEDIUM    ADA-015  T1210      WEB01$          Windows Server 2012 R2 Standard
LOW       ADA-006  T1078.002  hakan.sahin     last logon 189 days ago (2026-06-15)
LOW       ADA-006  T1078.002  temp.intern     never logged on, created 399 days ago
LOW       ADA-006  T1078.002  WS-0099$        last logon 229 days ago (2026-05-06)
LOW       ADA-007  T1078.002  hakan.sahin     password set 559 days ago (2025-06-10)
LOW       ADA-007  T1078.002  svc.sql         password set 1179 days ago (2023-09-29)
LOW       ADA-013  T1098      selin.arslan    adminCount=1, no protected group membership
LOW       ADA-015  T1210      KIOSK-01$       Windows 10 Enterprise LTSC
INFO      ADA-008  -          adm.akoc        Domain Admins via IT-Tier0; Administrators via IT-Tier0 > Dom...
INFO      ADA-008  -          adm.eaydin      Enterprise Admins (direct); Administrators via Enterprise Admins
INFO      ADA-008  -          adm.old         Domain Admins (direct); Administrators via Domain Admins
INFO      ADA-008  -          adm.zkaya       Domain Admins (direct); Administrators via Domain Admins
INFO      ADA-008  -          Administrator   Administrators (direct); Domain Admins (direct); Schema Admin...
INFO      ADA-008  -          help.desk1      Account Operators (direct)
INFO      ADA-008  -          ops.bsen        Domain Admins via Tier0-Ops > IT-Tier0; Administrators via Ti...
INFO      ADA-008  -          svc.backup      Backup Operators (direct)

40 finding(s) [critical=2, high=12, medium=11, low=7, info=8] in corp.example; risk score 100/100 (critical)
```

The risk score adds a weight for every check that fired (critical 20, high 10, medium 5,
low 2, plus 1 per extra finding up to 5) and caps at 100. The sample domain is broken on
purpose, so it hits the cap.

## Input formats

**Native JSON.** LDAP attribute names, case does not matter:

```json
{
  "domain": "corp.example",
  "users": [
    {
      "distinguishedName": "CN=SQL Service,OU=Service Accounts,DC=corp,DC=example",
      "sAMAccountName": "svc.sql",
      "userAccountControl": 66048,
      "objectSid": "S-1-5-21-3623811015-3361044348-30300820-1111",
      "servicePrincipalName": ["MSSQLSvc/sql01.corp.example:1433"],
      "memberOf": ["CN=SQL Admins,OU=Groups,DC=corp,DC=example"],
      "lastLogonTimestamp": "2026-12-21T05:43:00Z",
      "pwdLastSet": "2023-09-29T05:43:00Z"
    }
  ],
  "groups": [{ "distinguishedName": "...", "objectSid": "...", "member": ["..."] }],
  "computers": [{ "distinguishedName": "...", "operatingSystem": "Windows Server 2019 Standard" }]
}
```

Fields used: `distinguishedName` (required), `sAMAccountName`, `name`, `userAccountControl`,
`objectSid`, `primaryGroupID`, `servicePrincipalName`, `memberOf`, `member`, `adminCount`,
`lastLogonTimestamp`, `pwdLastSet` (`0` means "must change at next logon"), `whenCreated`,
`operatingSystem`, `dNSHostName`, `msDS-AllowedToDelegateTo`.

**PowerShell.** A JSON array (or a single object) as written by `ConvertTo-Json`. The type
comes from `ObjectClass`. If `userAccountControl` is missing, it is rebuilt from `Enabled`,
`PasswordNeverExpires`, `DoesNotRequirePreAuth`, `TrustedForDelegation` and the other
boolean properties. UTF-16 files from Windows PowerShell 5.1 are fine.

**LDIF.** Output of `ldifde` or `ldapsearch`, with folded lines and base64 values.

You can pass several files or a folder; objects with the same DN are merged.

## Exporting data from AD safely

Use a normal, non-admin domain account. Every attribute used here is readable by
authenticated users by default. The export contains names and account details, so treat it
as sensitive: keep it on an encrypted disk, do not commit it, delete it when the audit is done.

PowerShell (RSAT ActiveDirectory module):

```powershell
$u = 'servicePrincipalName','userAccountControl','memberOf','lastLogonTimestamp','pwdLastSet',
     'adminCount','primaryGroupID','msDS-AllowedToDelegateTo','whenCreated'
Get-ADUser -Filter * -Properties $u | ConvertTo-Json -Depth 3 | Out-File users.json -Encoding utf8
Get-ADGroup -Filter * -Properties member,adminCount | ConvertTo-Json -Depth 3 | Out-File groups.json -Encoding utf8
Get-ADComputer -Filter * -Properties ($u + 'operatingSystem','dNSHostName') |
    ConvertTo-Json -Depth 3 | Out-File computers.json -Encoding utf8
```

`-Properties *` also works, it is just bigger and holds more personal data than needed.

ldifde on a domain-joined Windows host:

```cmd
ldifde -f corp.ldif -d "DC=corp,DC=example" -r "(|(objectClass=user)(objectClass=group)(objectClass=computer))" -l "objectClass,distinguishedName,sAMAccountName,name,userAccountControl,objectSid,primaryGroupID,servicePrincipalName,memberOf,member,adminCount,lastLogonTimestamp,pwdLastSet,whenCreated,operatingSystem,dNSHostName,msDS-AllowedToDelegateTo"
```

ldapsearch from Linux (`-W` asks for the password, so it does not end up in shell history):

```bash
ldapsearch -LLL -H ldaps://dc01.corp.example -D audit@corp.example -W \
  -b "DC=corp,DC=example" -E pr=500/noprompt \
  "(|(objectClass=user)(objectClass=group)(objectClass=computer))" \
  objectClass sAMAccountName userAccountControl objectSid primaryGroupID servicePrincipalName \
  memberOf member adminCount lastLogonTimestamp pwdLastSet whenCreated operatingSystem \
  dNSHostName msDS-AllowedToDelegateTo > corp.ldif
```

## Live mode

```bash
export AD_AUDIT_USER='audit@corp.example'
read -rs AD_AUDIT_PASSWORD && export AD_AUDIT_PASSWORD
ad-audit scan --live --server dc01.corp.example --base-dn "DC=corp,DC=example" --ca-file corp-ca.pem
```

- Credentials come only from `AD_AUDIT_USER` / `AD_AUDIT_PASSWORD` or an interactive prompt,
  never from command line arguments, and are never printed or logged.
- The ldap3 connection is opened with `read_only=True` and only runs a paged search.
- LDAPS (636) is the default with certificate checks. `--tls starttls` is supported.
  Plain LDAP needs `--tls none --allow-plaintext` because the password would cross the network
  in clear text.
- `DOMAIN\user` uses NTLM, `user@domain` or a DN uses a simple bind. NTLM needs MD4, which
  OpenSSL 3 builds often lack; `pip install -e ".[ntlm]"` adds pycryptodome for that.

## Docker

```bash
docker build -t loriel-ad-audit .
docker run --rm -v "$PWD/samples:/data:ro" loriel-ad-audit scan -i /data/corp-example.ldif
```

The image is based on `python:3.12-slim` and runs as an unprivileged user.

## Limitations

- `lastLogonTimestamp` replicates with a delay of up to about 14 days, so stale results are
  approximate by design.
- No ACL analysis yet: DCSync rights, GenericAll/WriteDACL paths, resource-based constrained
  delegation (`msDS-AllowedToActOnBehalfOfOtherIdentity`), GPOs, trusts and LAPS are out of
  scope. Use BloodHound or PingCastle for that.
- Fine-grained password policies are not read, so "password never expires" and password age
  are judged only from the account itself.
- Cross-forest memberships through foreign security principals are not resolved.
- If an export has no SIDs, privileged groups are found by their English names only.
- Live mode is tested with ldap3's mock server, not against a real domain controller in CI.
  The NTLM bind path in particular has not been tried against a real DC.

## Ethics

Run this only on domains you own or have written permission to audit. Even read-only LDAP
queries can show up in monitoring, so tell the people who run the directory before you start.
The sample data is fictional; `corp.example` is a reserved example domain.

## TR

`ad-audit`, bir Active Directory domainindeki riskli ayarları bulan bir komut satırı aracı.
Kerberoasting ve AS-REP roasting'e açık hesapları, sınırsız ve protocol transition'lı
delegasyonu, eski krbtgt parolasını, iç içe gruplar üzerinden Domain Admins olan hesapları,
devre dışı ama hâlâ yetkili kalmış hesapları ve desteği bitmiş Windows sürümlerini raporlar.
Her bulgunun bir önem derecesi, çözüm önerisi ve uygun olanlarda MITRE ATT&CK karşılığı var.

LDIF ya da JSON export (PowerShell `ConvertTo-Json` çıktısı dahil) ile çevrimdışı çalışır;
istenirse LDAPS üzerinden salt okunur bağlantıyla canlı sorgu da yapar. Kimlik bilgileri
sadece ortam değişkeninden veya ekrandan istenir, komut satırına yazılmaz ve loglanmaz.
Çıktı tablo, JSON veya Markdown rapor olabilir; `--fail-on` ile belirli bir seviyenin
üstünde bulgu varsa çıkış kodu 1 döner, böylece CI içinde de kullanılabilir.

Sadece yetkiniz olan domainlerde kullanın.

## License

[MIT](LICENSE)
