# VULN-11: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in CharFilter2 via /goform/formWlSiteSurvey (selSSID)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow (via CWE-806 Buffer Access Using Size of Source Buffer)` |
| **Endpoint** | `POST /goform/formWlSiteSurvey (also reachable via /goform/formWizSurvey)` |
| **Parameter(s)** | `selSSID (with done=1)` |
| **Function** | `CharFilter2 (0x423c04) called from formWlSiteSurvey (0x43a298)` |
| **Unsafe Sink** | `strncpy(v4[1024], a1, strlen(a1)) @ 0x423c70 and strcpy(a1, v4) @ 0x423cd0` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

When `done` is non-empty (`0x43b4d4`), `formWlSiteSurvey` (`0x43a1b0`) skips wireless scanning and passes `selSSID` (up to 2,048 bytes from `websGetVar`) directly to `CharFilter2(char *a1)` (`0x423c04`). `CharFilter2` declares a 1,024-byte stack buffer `char v4[1024]`, computes `v2 = strlen(a1)` (`0x423c54`), and passes the *source* length `v2` instead of `sizeof(v4)` to `strncpy(v4, a1, v2)` (`0x423c70`), overflowing `v4[1024]` when `selSSID` exceeds 1,024 bytes (`CharFilter3` @ `0x423cf8` and `CharFilter4` @ `0x423dc0` exhibit the identical defect).

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: CharFilter2 @ 0x423c04 (called from formWlSiteSurvey @ 0x43a298 when done != "")
char *__fastcall CharFilter2(char *a1)
{
  size_t v2;
  char v4[1024]; // [sp+18h] [-400h] BYREF

  memset(v4, 0, sizeof(v4));        /* 0x423c3c */
  v2 = strlen(a1);                  /* 0x423c54 — up to 2048 bytes */
  strncpy(v4, a1, v2);              /* 0x423c70 — bound is strlen(src), overflows v4[1024]! */
  sub_4239C0(v4, "\\", "\\\\");   /* 0x423c98 */
  sub_4239C0(v4, "\"", "\\\"");   /* 0x423cb8 */
  strcpy(a1, v4);                   /* 0x423cd0 */
  return a1;
}
```

### Hardware Independence & Emulation Validity

Because `done=1` takes the non-refresh branch at `0x43b4d4`, `formWlSiteSurvey` completely bypasses `getWlSiteSurveyRequest("wlan0", ...)` and calls `CharFilter2(selSSID)` directly in userspace memory without touching any wireless interface.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formWlSiteSurvey` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Sending `done=1` with a 1,100-byte alphanumeric `selSSID` overflowed `v4[1024]` in `CharFilter2` and terminated `/bin/webs`:
  ```text
  boa: starting server pid=142, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Distinct shared string-escaping helper (`CharFilter2` at `0x423c04`, plus `CharFilter3`/`CharFilter4`) and distinct endpoint (`/goform/formWlSiteSurvey`).

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Validate that `selSSID` does not exceed 32 bytes (IEEE 802.11 maximum SSID length) before calling `CharFilter*`, and pass explicit destination buffer sizes to `CharFilter2/3/4`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
