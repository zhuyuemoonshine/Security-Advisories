# VULN-05: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/formWpsStart (pinCode)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/formWpsStart` |
| **Parameter(s)** | `pinCode (when configOption=pin and confMode=0)` |
| **Function** | `formWpsStart (0x4343dc)` |
| **Unsafe Sink** | `system(v21) @ 0x434700` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

When `configOption` equals `"pin"` and `confMode` is `"0"` (AP PIN mode), `formWpsStart` (`0x4343dc`) formats the unvalidated `pinCode` parameter (`0x43445c`) into `"/bin/wps.sh wlan0 ap %s"` (`0x4346a4`) and passes the resulting string to `system(v21)` at `0x434700` under OS `root` privileges.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formWpsStart @ 0x4343dc (excerpt)
char v21[104]; // [sp+18h] [-78h]
char v22[16];  // [sp+80h] [-10h]
Var = (char *)websGetVar(a1, (int)"confMode", &unk_459560);           /* 0x434438 */
v3  = (const char *)websGetVar(a1, (int)"configOption", &unk_459560); /* 0x434458 */
v6  = (const char *)websGetVar(a1, (int)"pinCode", &unk_459560);      /* 0x43445c */
...
else if ( v9 == 1 ) { /* confMode == "0" && configOption == "pin" */
  sprintf(v21, "/bin/wps.sh wlan0 ap %s", v6);                        /* 0x4346a4 */
}
system(v21);                                                          /* 0x434700 */
strcpy(v22, v6);                                                      /* 0x434718 */
```

### Hardware Independence & Emulation Validity

The branch selection (`strcmp(v3, "pin") == 0` and `confMode == "0"`) and `system(v21)` invocation (`0x434700`) occur purely in userspace inside `/bin/webs`; `/bin/sh` evaluates `$()` command substitution before `/bin/wps.sh` interacts with any wireless interface.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formWpsStart` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Supplying `confMode=0&configOption=pin` with a short `$()` marker expression in `pinCode` returned `HTTP/1.0 302 Moved Permanently` and created `/tmp/wre_poc_005` (`005:present`) under `root`.

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Under CVE CNA Operational Rules Section 4.2.11, this `CWE-78` command injection is independently fixable from the `v21[104]` / `v22[16]` stack buffer overflows (`VULN-10`, `CWE-121`): replacing `sprintf`/`strcpy` with `snprintf` prevents stack corruption while still allowing a short `< 15`-byte `$()` command injection (e.g., `$(sh</tmp/a)`) to execute via `system(v21)`.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Validate `pinCode` strictly as 4 or 8 numeric digits (`0-9`) before formatting or copying, and invoke `/bin/wps.sh` via `execve()` argument arrays.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
