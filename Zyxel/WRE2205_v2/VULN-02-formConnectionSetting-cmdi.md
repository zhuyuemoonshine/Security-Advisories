# VULN-02: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/formConnectionSetting (max_Conn / timeOut)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/formConnectionSetting` |
| **Parameter(s)** | `max_Conn, timeOut` |
| **Function** | `formConnectionSetting (0x426cd0)` |
| **Unsafe Sink** | `system(v5) @ 0x426d64 and 0x426db4` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formConnectionSetting` (`0x426cd0`) reads `max_Conn` (`0x426d28`) and `timeOut` (`0x426d48`) without numeric validation or shell metacharacter filtering, interpolates each value into an `echo %s > /proc/sys/net/ipv4/...` command string (`0x426d4c`, `0x426d9c`), and passes the buffer to `system()` at `0x426d64` and `0x426db4` under OS `root` privileges.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formConnectionSetting @ 0x426cd0
int __fastcall formConnectionSetting(_DWORD *a1)
{
  const char *Var;
  const char *v3;
  char v5[104]; // [sp+18h] [-68h]

  Var = (const char *)websGetVar(a1, (int)"max_Conn", &unk_454E60); /* 0x426d28 */
  v3  = (const char *)websGetVar(a1, (int)"timeOut",  &unk_454E60); /* 0x426d48 */
  sprintf(v5, "echo %s > /proc/sys/net/ipv4/ip_conntrack_max", Var); /* 0x426d4c */
  system(v5);                                                        /* 0x426d64 */
  sprintf(v5, "echo %s > /proc/sys/net/ipv4/netfilter/ip_conntrack_tcp_timeout_established", v3); /* 0x426d9c */
  system(v5);                                                        /* 0x426db4 */
  return websRedirect(a1, "connectionsetting.asp");                  /* 0x426e08 */
}
```

### Hardware Independence & Emulation Validity

The source-to-sink path (`websGetVar` -> `sprintf` -> `system`) executes purely in userspace inside the unmodified `/bin/webs` binary with a short, within-bounds input string (< 40 bytes) and does not depend on any hardware peripheral.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formConnectionSetting` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: A short within-bounds `max_Conn` value containing `$()` command substitution returned `HTTP/1.0 302 Moved Permanently` without overflowing `v5[104]` and created `/tmp/wre_poc_002` (`002:present`) as `root`.

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Under CVE CNA Operational Rules Section 4.2.11, this `CWE-78` command injection is independently fixable from the `v5[104]` stack-based buffer overflow (`VULN-07`, `CWE-121`): replacing `sprintf` with `snprintf(v5, sizeof(v5), ...)` fixes the stack overflow while leaving shell command injection via `system()` completely intact.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Validate `max_Conn` and `timeOut` strictly as bounded positive integers and write directly to `/proc/sys/...` files via standard C file I/O (`open`/`write`) rather than invoking `/bin/sh` via `system()`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
