# VULN-08: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in /goform/formHwSet (v22[704])

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow` |
| **Endpoint** | `POST /goform/formHwSet` |
| **Parameter(s)** | `Anntena, txofdm (and other formatted hardware parameters)` |
| **Function** | `formHwSet (0x429aa0)` |
| **Unsafe Sink** | `sprintf(v22[704], ...) @ 0x429b60, 0x42a1b4 (and sibling sites)` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formHwSet` (`0x429aa0`) declares a 704-byte stack buffer `char v22[704]` and formats up to 2,048-byte HTTP parameters into `v22` via unbounded `sprintf()` calls — including `Anntena` (`0x429b60`) and `txofdm` (`0x42a1b4`, which already consumes ~460 bytes of `v22` with literal `"14 14 ..."` padding before appending `%s`).

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formHwSet @ 0x429aa0 (excerpt)
char v22[704]; // [sp+20h] [-2C0h] BYREF
Var = (const char *)websGetVar(a1, (int)"Anntena", &unk_4560BC); /* 0x429afc */
if ( *Var ) {
  sprintf(v22, "echo TxAntenna=%s >> /etc/Wireless/RT2860AP/RT2860AP.dat", Var); /* 0x429b60 — unbounded */
  system(v22);
}
...
v16 = (const char *)websGetVar(a1, (int)"txofdm", &unk_4560BC);  /* 0x42a194 */
if ( *v16 ) {
  sprintf(v22, "flash set HW_TX_POWER_OFDM %s 14 14 ... [~460 bytes]", v16);     /* 0x42a1b4 — unbounded */
  system(v22);
}
```

### Hardware Independence & Emulation Validity

`sprintf(v22, ..., Var)` at `0x429b60` overwrites the userspace stack frame of `formHwSet` immediately upon formatting an overlong `Anntena` parameter, regardless of whether `wlan0` / `RT2860AP` kernel drivers are present.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formHwSet` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Sending a 900-byte alphanumeric `Anntena` string corrupted the stack frame and terminated `/bin/webs`:
  ```text
  boa: starting server pid=65, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Independently fixable from `VULN-03` (`CWE-78`, such as `system(comd)` at `0x42a0ac`): triggered with pure alphanumeric input (`'A'*900`) and requires explicit length bounds / `snprintf(v22, sizeof(v22), ...)`.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Validate parameter lengths before formatting and replace all `sprintf()` calls in `formHwSet` with `snprintf(v22, sizeof(v22), ...)`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
