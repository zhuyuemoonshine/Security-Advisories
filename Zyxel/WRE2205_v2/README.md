# Zyxel WRE2205 v2 Firmware V1.00(AANK.5)C0 Security Advisories

| Field                           | Details                                                      |
| ------------------------------- | ------------------------------------------------------------ |
| **Vendor & Product**            | Zyxel WRE2205 v2 Wireless N300 Range Extender                |
| **Product Lifecycle**           | End-of-Life (EOL since February 2019; unsupported when reported) |
| **Tested Firmware**             | `V1.00(AANK.5)C0` (`WRE2205_v2_V1.00(AANK.5)C0_20171101_KRACK_hotfix`, built Nov 1, 2017 — latest official release) |
| **Affected Component**          | `/bin/webs` (`Boa/0.94.14rc21`, 32-bit MSB MIPS, SHA-256: `c1988061b20867d96c6211b1dc9a07a19f7c49522dccd6333197306854d661c1`) |
| **Authentication Prerequisite** | Valid HTTP Basic Web management credentials (`USER_NAME`, factory default `admin`); `/bin/webs` executes as OS `root` |
| **Discoverer**                  | Yishuo Wang                                                  |

## Advisory Index (12 Independently Fixable Vulnerabilities)

| ID          | Advisory Document                                            | Weakness  | Endpoint                                                     | Vulnerable Function & Sink                                   |
| ----------- | ------------------------------------------------------------ | --------- | ------------------------------------------------------------ | ------------------------------------------------------------ |
| **VULN-01** | [VULN-01-formAccept-cmdi.md](VULN-01-formAccept-cmdi.md)     | `CWE-78`  | `POST /goform/formAccept`                                    | `formAccept (0x42758c)` -> `system(Var) @ 0x4275d8`          |
| **VULN-02** | [VULN-02-formConnectionSetting-cmdi.md](VULN-02-formConnectionSetting-cmdi.md) | `CWE-78`  | `POST /goform/formConnectionSetting`                         | `formConnectionSetting (0x426cd0)` -> `system(v5) @ 0x426d64 and 0x426db4` |
| **VULN-03** | [VULN-03-formHwSet-cmdi.md](VULN-03-formHwSet-cmdi.md)       | `CWE-78`  | `POST /goform/formHwSet`                                     | `formHwSet (0x429aa0)` -> `system(v13) @ 0x42a0ac (and formatted system(v22) calls)` |
| **VULN-04** | [VULN-04-formWlanMP-cmdi.md](VULN-04-formWlanMP-cmdi.md)     | `CWE-78`  | `POST /goform/formWlanMP`                                    | `formWlanMP (0x4349b0)` -> `system(v12) @ 0x43511c`          |
| **VULN-05** | [VULN-05-formWpsStart-cmdi.md](VULN-05-formWpsStart-cmdi.md) | `CWE-78`  | `POST /goform/formWpsStart`                                  | `formWpsStart (0x4343dc)` -> `system(v21) @ 0x434700`        |
| **VULN-06** | [VULN-06-mp-cmdi.md](VULN-06-mp-cmdi.md)                     | `CWE-78`  | `POST /goform/mp`                                            | `mp (0x430c38)` -> `system(v19) @ 0x430eb8`                  |
| **VULN-07** | [VULN-07-formConnectionSetting-bof.md](VULN-07-formConnectionSetting-bof.md) | `CWE-121` | `POST /goform/formConnectionSetting`                         | `formConnectionSetting (0x426cd0)` -> `sprintf(v5[104], ...) @ 0x426d4c and 0x426d9c` |
| **VULN-08** | [VULN-08-formHwSet-bof.md](VULN-08-formHwSet-bof.md)         | `CWE-121` | `POST /goform/formHwSet`                                     | `formHwSet (0x429aa0)` -> `sprintf(v22[704], ...) @ 0x429b60, 0x42a1b4 (and sibling sites)` |
| **VULN-09** | [VULN-09-formWlanMP-bof.md](VULN-09-formWlanMP-bof.md)       | `CWE-121` | `POST /goform/formWlanMP`                                    | `formWlanMP (0x4349b0)` -> `sprintf(v12[304], ...) @ 0x435104` |
| **VULN-10** | [VULN-10-formWpsStart-bof.md](VULN-10-formWpsStart-bof.md)   | `CWE-121` | `POST /goform/formWpsStart`                                  | `formWpsStart (0x4343dc)` -> `sprintf(v21[104], ...) @ 0x4346a4 and strcpy(v22[16], v6) @ 0x434718` |
| **VULN-11** | [VULN-11-CharFilter2-bof.md](VULN-11-CharFilter2-bof.md)     | `CWE-121` | `POST /goform/formWlSiteSurvey (also reachable via /goform/formWizSurvey)` | `CharFilter2 (0x423c04) called from formWlSiteSurvey (0x43a298)` -> `strncpy(v4[1024], a1, strlen(a1)) @ 0x423c70 and strcpy(a1, v4) @ 0x423cd0` |
| **VULN-12** | [VULN-12-send_r_moved_perm-bof.md](VULN-12-send_r_moved_perm-bof.md) | `CWE-121` | `POST /goform/formStats (and other handlers passing submit-url / wlan-url to websRedirect)` | `send_r_moved_perm (0x40f4b8) via websRedirect` -> `sprintf(v9[200], ...) @ 0x40f620 and sprintf(v8[256], ...) @ 0x40f640` |

## Disclosure & Vendor CNA Coordination Timeline

- **2026-11-30**: Static binary decompilation completed on `/bin/webs` (`V1.00(AANK.5)C0`); verified zero prior NVD CVE records for `WRE2205`.
- **2026-12-01**: Dynamic QEMU full-system verification and HTTP 401 negative authentication controls completed across all endpoints.
- **2026-12-09 (17:47 UTC+8)**: Privately reported all 12 findings to Zyxel PSIRT (`security@zyxel.com.tw`) with full decompilation and dynamic verification artifacts.
- **2026-12-09 (19:50 UTC+8)**: Zyxel PSIRT replied confirming that WRE2205 v2 has been End-of-Life (EOL) for many years and no longer receives firmware patches, and citing its physical-device assessment requirement; Zyxel closed the case without further pursuit or CVE ID assignment.
- **2026-12-09**: Published split technical advisories to support CVE assignment via MITRE CNA-LR (`unsupported-when-assigned`).
