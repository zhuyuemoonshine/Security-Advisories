# VULN-10: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in /goform/formWpsStart (v21[104] and v22[16])

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow` |
| **Endpoint** | `POST /goform/formWpsStart` |
| **Parameter(s)** | `pinCode (with configOption=pin or pbc)` |
| **Function** | `formWpsStart (0x4343dc)` |
| **Unsafe Sink** | `sprintf(v21[104], ...) @ 0x4346a4 and strcpy(v22[16], v6) @ 0x434718` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formWpsStart` (`0x4343dc`) allocates `char v21[104]` and `char v22[16]` (`[sp+80h] [-10h]`, immediately adjacent to saved frame registers) on the stack. It formats `pinCode` (up to 2,048 bytes) into `v21[104]` via unbounded `sprintf()` at `0x4346a4`, and unconditionally copies `pinCode` into the 16-byte buffer `v22[16]` via unbounded `strcpy(v22, v6)` at `0x434718` whenever `configOption` is `"pin"` or `"pbc"`.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formWpsStart @ 0x4343dc (excerpt)
char v21[104]; // [sp+18h] [-78h] BYREF
char v22[16];  // [sp+80h] [-10h] BYREF
...
v6 = (const char *)websGetVar(a1, (int)"pinCode", &unk_459560); /* 0x43445c */
...
else if ( v9 == 1 ) {
  sprintf(v21, "/bin/wps.sh wlan0 ap %s", v6);                  /* 0x4346a4 — overflows v21[104] */
}
system(v21);
strcpy(v22, v6);                                                /* 0x434718 — overflows v22[16] (>=16 bytes) */
```

### Hardware Independence & Emulation Validity

`strcpy(v22, v6)` at `0x434718` executes unconditionally in userspace inside `/bin/webs` (even in `configOption=pbc` or `confMode=1` branches where `pinCode` is not formatted into `system()`), directly overwriting the stack frame when `strlen(pinCode) >= 16`.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formWpsStart` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Sending a 240-byte alphanumeric `pinCode` corrupted stack memory and terminated `/bin/webs`:
  ```text
  boa: starting server pid=95, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Independently fixable from `VULN-05` (`CWE-78` command injection): `strcpy(v22, v6)` at `0x434718` is a separate memory-copy defect into a 16-byte buffer that triggers even with pure numeric/alphanumeric input or in branches where `pinCode` never enters `system()`.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Enforce strict length checking (`strlen(pinCode) <= 8`) prior to any copy and replace `strcpy`/`sprintf` with bounded `snprintf`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
