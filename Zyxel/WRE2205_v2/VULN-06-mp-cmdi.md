# VULN-06: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/mp via Incomplete Semicolon Filtering (command)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/mp` |
| **Parameter(s)** | `command` |
| **Function** | `mp (0x430c38)` |
| **Unsafe Sink** | `system(v19) @ 0x430eb8` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`mp` (`0x430c38`) is an interactive HTML diagnostic console left enabled in production firmware. It reads `command` (`0x430c90`) and attempts to block command chaining solely by truncating at the first semicolon (`strchr(Var, ';')` at `0x430da4`), leaving `$()`, backticks, `|`, `&`, and newlines intact when formatting `"/bin/rftest.sh %s > /tmp/rftest.out"` (`0x430ea0`) and invoking `system(v19)` at `0x430eb8` (and subsequently echoing `/tmp/rftest.out` back in the HTTP response).

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: mp @ 0x430c38 (excerpt)
char v19[504]; // [sp+18h] [-1F8h]
Var = (const char *)websGetVar(a1, (int)"command", &unk_4560BC); /* 0x430c90 */
...
v3 = strchr(Var, ';');                                           /* 0x430da4 */
if ( v3 )
  *v3 = 0;                                                       /* 0x430db8 */
...
sprintf(v19, "/bin/rftest.sh %s > /tmp/rftest.out", Var);        /* 0x430ea0 */
system(v19);                                                     /* 0x430eb8 */
```

### Hardware Independence & Emulation Validity

All request parsing, `strchr` truncation, and `system(v19)` execution take place purely in userspace inside `/bin/webs` without any hardware dependency.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/mp` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Supplying a semicolon-free `$()` expression in `command` returned `HTTP/1.0 200 OK` and created `/tmp/wre_poc_006` (`006:present`) under `root`.

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Distinct diagnostic endpoint (`/goform/mp`), distinct handler (`mp` at `0x430c38`), and distinct incomplete-blacklist root cause (`strchr(..., ';')`).

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Remove the `/goform/mp` manufacturing test handler from production firmware builds.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
