# VULN-09: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in /goform/formWlanMP (v12[304])

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow` |
| **Endpoint** | `POST /goform/formWlanMP` |
| **Parameter(s)** | `ateFunc (and 29 concatenated ATE / e2p* parameters)` |
| **Function** | `formWlanMP (0x4349b0)` |
| **Unsafe Sink** | `sprintf(v12[304], ...) @ 0x435104` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

`formWlanMP` (`0x4349b0`) allocates a 304-byte stack buffer `char v12[304]` and uses a single unbounded `sprintf()` at `0x435104` to format `"/bin/rftest_old.sh"` followed by 30 request parameters (each capable of carrying up to 2,048 bytes from `websGetVar`), overflowing `v12[304]` and corrupting local pointer variables and saved registers on the stack.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: formWlanMP @ 0x4349b0 (excerpt)
char v12[304]; // [sp+88h] [-188h] BYREF
Var = (const char *)websGetVar(a1, (int)"ateFunc", &unk_459560); /* 0x434a38 */
...
sprintf(
  v12,
  "/bin/rftest_old.sh %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s",
  Var, v14, v17, v16, v15, v25, v26, v27, v28, v29, v30, v31, v18, v19, v20,
  v21, v22, v23, v24, v32, v33, v2, v3, v4, v5, v6, v7, v9, v8, v34); /* 0x435104 — overflows v12[304] */
```

### Hardware Independence & Emulation Validity

Stack corruption occurs during the userspace `sprintf()` call at `0x435104` inside `/bin/webs` without requiring `/bin/rftest_old.sh` or physical RF hardware.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formWlanMP` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Sending a 400-byte alphanumeric `ateFunc` parameter overwrote stack memory and terminated `/bin/webs`:
  ```text
  boa: starting server pid=87, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Independently fixable from `VULN-04` (`CWE-78` command injection): triggered with pure alphanumeric input (`'A'*400`) containing no shell metacharacters.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Disable `formWlanMP` in production firmware or enforce strict per-parameter length limits and `snprintf(v12, sizeof(v12), ...)`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
