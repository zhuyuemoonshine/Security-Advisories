# VULN-01: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/formAccept (submit-url)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/formAccept` |
| **Parameter(s)** | `submit-url` |
| **Function** | `formAccept (0x42758c)` |
| **Unsafe Sink** | `system(Var) @ 0x4275d8` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formAccept` (`0x42758c`) retrieves the HTTP request parameter `submit-url` via `websGetVar()` (`0x4275dc`, allowing up to 2,048 bytes via `getcgiparam` at `0x413a94`) and passes the raw, unvalidated pointer directly as the command argument to `system()` at `0x4275d8` under OS `root` privileges before performing post-request redirection.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formAccept @ 0x42758c
int __fastcall formAccept(_DWORD *a1)
{
  const char *Var;
  _DWORD *v3;
  int v4;
  int (*v5)();

  Var = (const char *)websGetVar(a1, (int)"submit-url", &unk_4560BC); /* 0x4275dc */
  system(Var);                                                        /* 0x4275d8 */
  v3 = a1;
  v4 = (int)Var;
  v5 = (int (*)())websRedirect;                                       /* 0x427608 */
  if ( !*Var ) {
    v4 = 200;
    v5 = websDone;
  }
  return v5(v3, v4);
}
```

### Hardware Independence & Emulation Validity

The entire execution path (`auth_authorize` -> `auth_check_userpass2` checking APMIB IDs 54/55 in memory -> `formAccept` -> `websGetVar("submit-url")` -> `system(Var)`) is pure userspace HTTP parsing and process invocation inside the unmodified vendor `/bin/webs` binary, with zero dependency on physical Wi-Fi radio, NVRAM kernel drivers, or GPIO peripherals.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formAccept` without credentials returned `HTTP/1.0 401 Unauthorized`; guest marker `/tmp/wre_poc_001` was not created.
- **Authenticated Verification (`admin` Basic Auth)**: `POST /goform/formAccept` returned `HTTP/1.0 302 Moved Permanently` and executed the command under `root`, creating `/tmp/wre_poc_001` (`001:present:WRE_POC_001`).

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Independent handler (`formAccept` at `0x42758c`) and direct `system(Var)` sink (`0x4275d8`), separate from all other `/goform/*` handlers and from the downstream `send_r_moved_perm` redirect stack buffer overflow (`VULN-12`).

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Remove the `system(Var)` call entirely from `formAccept` and validate `submit-url` against a strict allowlist of relative local `.asp` pages.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
