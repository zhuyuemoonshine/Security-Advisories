# VULN-03: Zyxel WRE2205 v2 — Authenticated OS Command Injection in /goform/formHwSet (comd and Hardware Parameters)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')` |
| **Endpoint** | `POST /goform/formHwSet` |
| **Parameter(s)** | `comd (direct system() sink), plus Anntena, Mcs, regDomain, nic0Addr, nic1Addr, wlanAddr, wanAddr, wlanSSID, wlanChan, initgain, txcck, txofdm` |
| **Function** | `formHwSet (0x429aa0)` |
| **Unsafe Sink** | `system(v13) @ 0x42a0ac (and formatted system(v22) calls)` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formHwSet` (`0x429aa0`) reads the `comd` HTTP parameter (`0x42a078`) and passes it directly to `system(v13)` at `0x42a0ac` without copying it through any stack buffer or applying any validation. Twelve additional hardware parameters (`Anntena`, `Mcs`, `regDomain`, `nic0Addr`, `nic1Addr`, `wlanAddr`, `wanAddr`, `wlanSSID`, `wlanChan`, `initgain`, `txcck`, `txofdm`) are also interpolated unsanitized into shell commands executed via `system()`.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formHwSet @ 0x429aa0 (excerpt)
char v22[704]; // [sp+20h] [-2C0h]
Var = (const char *)websGetVar(a1, (int)"Anntena", &unk_4560BC); /* 0x429afc */
if ( *Var ) {
  sprintf(v22, "echo TxAntenna=%s >> /etc/Wireless/RT2860AP/RT2860AP.dat", Var); /* 0x429b60 */
  system(v22);                                                                   /* 0x429b78 */
}
...
v13 = (const char *)websGetVar(a1, (int)"comd", &unk_4560BC);    /* 0x42a078 */
if ( *v13 ) {
  puts(v13);                                                     /* 0x42a094 */
  system(v13);                                                   /* 0x42a0ac */
}
```

### Hardware Independence & Emulation Validity

When `comd` is supplied with empty optional hardware fields, execution flows directly from `websGetVar(a1, "comd", ...)` (`0x42a078`) to `system(v13)` (`0x42a0ac`) inside `/bin/webs` with zero dependency on wireless drivers or physical hardware.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formHwSet` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Supplying a benign marker command in `comd` returned `HTTP/1.0 200 OK` and created `/tmp/wre_poc_003` (`003:present`) under OS `root`.

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Independently fixable from `VULN-08` (`CWE-121` stack buffer overflow in `v22[704]`): `comd` does not even use `v22[704]` and is passed directly from heap-allocated `websGetVar` storage to `system()` at `0x42a0ac`.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Remove the arbitrary `comd` command execution parameter from production firmware, validate all hardware fields strictly, and invoke system utilities via `execve()` argument arrays.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
