# VULN-07: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in /goform/formConnectionSetting (v5[104])

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow` |
| **Endpoint** | `POST /goform/formConnectionSetting` |
| **Parameter(s)** | `max_Conn, timeOut` |
| **Function** | `formConnectionSetting (0x426cd0)` |
| **Unsafe Sink** | `sprintf(v5[104], ...) @ 0x426d4c and 0x426d9c` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`websGetVar()` accepts HTTP parameter values up to 2,048 bytes (`getcgiparam(..., 2048)` at `0x413a94`). `formConnectionSetting` (`0x426cd0`) allocates a fixed 104-byte stack buffer `char v5[104]` and writes ~45-67 bytes of literal prefix plus `%s` (`max_Conn` at `0x426d4c`; `timeOut` at `0x426d9c`) using unbounded `sprintf()`, overwriting saved stack registers (`$s1`, `$s2`, `$ra`) when `max_Conn` exceeds ~58 bytes or `timeOut` exceeds ~36 bytes.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formConnectionSetting @ 0x426cd0
int __fastcall formConnectionSetting(_DWORD *a1)
{
  const char *Var;
  const char *v3;
  char v5[104]; // [sp+18h] [-68h] BYREF

  Var = (const char *)websGetVar(a1, (int)"max_Conn", &unk_454E60); /* 0x426d28 */
  v3  = (const char *)websGetVar(a1, (int)"timeOut",  &unk_454E60); /* 0x426d48 */
  sprintf(v5, "echo %s > /proc/sys/net/ipv4/ip_conntrack_max", Var); /* 0x426d4c — overflows v5[104] */
  system(v5);
  sprintf(v5, "echo %s > /proc/sys/net/ipv4/netfilter/ip_conntrack_tcp_timeout_established", v3); /* 0x426d9c */
  system(v5);
  return websRedirect(a1, "connectionsetting.asp");
}
```

### Hardware Independence & Emulation Validity

Stack frame corruption occurs immediately inside `sprintf()` in userspace memory (`0x426d4c`) and crashes `/bin/webs` on function epilogue return (`0x426e08`), completely independent of physical hardware.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formConnectionSetting` without credentials returned `HTTP/1.0 401 Unauthorized` without crashing.
- **Authenticated Verification (`admin` Basic Auth)**: Sending a 240-byte alphanumeric `max_Conn` string (containing zero shell metacharacters) overwrote the stack frame and terminated the single-process `Boa/0.94.14rc21` `/bin/webs` daemon:
  ```text
  boa: starting server pid=54, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Under CVE CNA Operational Rules Section 4.2.11, this `CWE-121` stack buffer overflow is independently fixable from `VULN-02` (`CWE-78`): filtering shell metacharacters (as verified with a pure `'A'*240` alphanumeric string) does not prevent `sprintf` from overflowing `v5[104]`.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Enforce strict numeric length bounds on `max_Conn` and `timeOut` and replace `sprintf()` with `snprintf(v5, sizeof(v5), ...)`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
