# VULN-04: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/formWlanMP (ATE RF Test Parameters)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/formWlanMP` |
| **Parameter(s)** | `ateFunc (and 29 additional ATE / e2p* parameters)` |
| **Function** | `formWlanMP (0x4349b0)` |
| **Unsafe Sink** | `system(v12) @ 0x43511c` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formWlanMP` (`0x4349b0`) is a residual manufacturing RF test handler left registered in `formsDefine` (`0x44a3c4`). It reads 30 ATE/EEPROM HTTP parameters (such as `ateFunc` at `0x434a38`), formats them without shell neutralization into `/bin/rftest_old.sh %s ...` (`0x435104`), and calls `system(v12)` at `0x43511c` as OS `root`.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formWlanMP @ 0x4349b0 (excerpt)
char v12[304]; // [sp+88h] [-188h]
Var = (const char *)websGetVar(a1, (int)"ateFunc", &unk_459560); /* 0x434a38 */
... /* reads 29 additional ate* and e2p* parameters; empty e2p* default to "null" */
sprintf(
  v12,
  "/bin/rftest_old.sh %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s",
  Var, v14, v17, v16, v15, v25, v26, v27, v28, v29, v30, v31, v18, v19, v20,
  v21, v22, v23, v24, v32, v33, v2, v3, v4, v5, v6, v7, v9, v8, v34); /* 0x435104 */
system(v12);                                                          /* 0x43511c */
```

### Hardware Independence & Emulation Validity

Because `/bin/sh -c` evaluates `$()` command substitution before attempting to execute `/bin/rftest_old.sh`, command execution succeeds in userspace even when `/bin/rftest_old.sh` and wireless RF hardware are absent.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formWlanMP` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: A short within-bounds `ateFunc` value containing `$()` command substitution returned `HTTP/1.0 302 Moved Permanently` without overflowing `v12[304]` and created `/tmp/wre_poc_004` (`004:present`) as `root`.

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Under CVE CNA Operational Rules Section 4.2.11, this `CWE-78` command injection is independently fixable from the `v12[304]` stack buffer overflow (`VULN-09`, `CWE-121`): bounding `sprintf` with `snprintf` prevents stack corruption while leaving `$()` shell execution in `system()` intact.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Unregister and remove the manufacturing `formWlanMP` endpoint from production firmware builds.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
