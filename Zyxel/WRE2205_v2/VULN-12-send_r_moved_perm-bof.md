# VULN-12: Zyxel WRE2205 v2 — Authenticated Stack-Based Buffer Overflow in send_r_moved_perm via Redirect Parameter (submit-url)

| Field | Value |
| --- | --- |
| **CVE ID** | Pending assignment |
| **Vendor & Product** | Zyxel WRE2205 v2 Wireless N300 Range Extender |
| **Lifecycle Status** | End-of-Life / Unsupported (EOL since February 2019) |
| **Affected Firmware** | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Binary** | `/bin/webs` (`Boa/0.94.14rc21`, MIPS 32-bit MSB, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Weakness** | `CWE-121: Stack-based Buffer Overflow` |
| **Endpoint** | `POST /goform/formStats (and other handlers passing submit-url / wlan-url to websRedirect)` |
| **Parameter(s)** | `submit-url` |
| **Function** | `send_r_moved_perm (0x40f4b8) via websRedirect` |
| **Unsafe Sink** | `sprintf(v9[200], ...) @ 0x40f620 and sprintf(v8[256], ...) @ 0x40f640` |
| **Authentication** | HTTP Basic Web management account (`USER_NAME`, default `admin`); `/bin/webs` runs as OS `root` |
| **Proposed CVSS v3.1** | `7.2 High (CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H) or 4.9 Medium (A:H daemon crash)` |
| **Discoverer** | Yishuo Wang |

---

## Root Cause Analysis

Handlers such as `formStats` pass the request parameter `submit-url` (up to 2,048 bytes) into `websRedirect`, which calls `send_r_moved_perm(int a1, char *a2)` (`0x40f4b8`). `send_r_moved_perm` allocates `char v8[256]` and `char v9[200]` on the stack. If `a2` lacks `"http://"`, `sprintf(v9, "http://%s/%s", host, v5)` (`0x40f620`) overflows `v9[200]`; subsequently, `sprintf(v8, "<html>...<a href=\"%s\">...", a2)` (`0x40f640`) formats ~165 bytes of static HTML plus `%s` into the 256-byte buffer `v8[256]`, overflowing the stack whenever the redirect URL exceeds ~90 bytes.

### Decompiled Binary Evidence (`/bin/webs`)

```c
// Binary: /bin/webs (SHA-256: c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1)
// Function: send_r_moved_perm @ 0x40f4b8
int __fastcall send_r_moved_perm(int a1, char *a2)
{
  _BYTE v7[6144]; // [sp+18h]   [-19C8h]
  char  v8[256];  // [sp+1818h] [-1C8h]
  char  v9[200];  // [sp+1918h] [-C8h]
  ...
  if ( !strstr(a2, "http://") ) {
    v5 = (*a2 == '/') ? (a2 + 1) : a2;
    sprintf(v9, "http://%s/%s", *(_DWORD *)(a1 + 116), v5); /* 0x40f620 — unbounded into v9[200] */
    a2 = v9;
  }
  sprintf(
    v8,
    "<html><head></head><body>\r\n"
    "\t\tThis document has moved to a new <a href=\"%s\">location</a>.\r\n"
    "\t\tPlease update your documents to reflect the new location.\r\n"
    "\t\t</body></html>\r\n",
    a2);                                                    /* 0x40f640 — unbounded into v8[256] */
  req_write(a1, v8);
  return req_flush(a1);
}
```

### Hardware Independence & Emulation Validity

`formStats` -> `websRedirect` -> `send_r_moved_perm` is pure HTTP response serialization inside `/bin/webs` with zero interaction with kernel drivers or hardware peripherals.

---

## Dynamic Verification Summary

Validation was conducted in a 32-bit big-endian MIPS QEMU full-system environment (`-snapshot`) executing the unmodified vendor `/bin/webs` binary and original rootfs:

- **Unauthenticated Negative Control**: `POST /goform/formStats` without credentials returned `HTTP/1.0 401 Unauthorized`.
- **Authenticated Verification (`admin` Basic Auth)**: Sending a 407-byte `http://...` value in `submit-url` to `/goform/formStats` overflowed `v8[256]` in `send_r_moved_perm` and terminated `/bin/webs`:
  ```text
  boa: starting server pid=173, port 80
  Authentication successful for admin from 172.17.0.1
  caught SIGSEGV, dumping core in /tmp
  ```

---

## Independent Fixability (CVE CNA Operational Rules Section 4.2.11)

Distinct core HTTP response helper (`send_r_moved_perm` at `0x40f4b8`) shared across redirect-capable form handlers.

---

## Remediation & EOL Mitigation

- **Code-Level Remediation**: Restrict redirect parameters to an allowlist of short local `.asp` filenames and replace `sprintf()` in `send_r_moved_perm` with `snprintf()` bounded to `sizeof(v9)` and `sizeof(v8)`.
- **EOL Operational Mitigation**: Zyxel has confirmed that WRE2205 v2 is an End-of-Life legacy model that no longer receives firmware patches. Organizations and users still operating WRE2205 v2 should retire and replace the device with actively supported hardware, or strictly restrict HTTP management access to trusted local administrative hosts and replace default credentials.

---

## Disclosure & Coordination Timeline

- **2026-11-30**: Static taint/decompilation analysis completed on `V1.00(AANK.5)C0` (`/bin/webs`); NVD check for `WRE2205` confirmed zero prior CVE records.
- **2026-12-01**: Dynamic verification and HTTP 401 authentication boundary control tests completed in QEMU full-system emulation.
- **2026-12-09 (17:47 UTC+8)**: Reported privately to Zyxel PSIRT (`security@zyxel.com.tw`) as the authorized Vendor CNA, providing the consolidated technical report and static/dynamic verification archive.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied noting that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its policy requiring physical-device testing rather than QEMU emulation; Zyxel stated it would not pursue the case further and did not assign CVE IDs.
- **2026-12-09**: Advisory published to support transparent EOL vulnerability tracking and CVE ID assignment via MITRE CNA-LR (`unsupported-when-assigned`).
