# Security & Responsible Disclosure Policy

Eidolon is an academic software-testing and fuzzing research framework published at **FSE 2026** (*Proc. ACM Softw. Eng.*, Vol. 3, No. FSE, Article FSE102, DOI: [10.1145/3808109](https://doi.org/10.1145/3808109)) to improve the correctness, reliability, and memory safety of open-source Fully Homomorphic Encryption (FHE) libraries.

## Coordinated Vulnerability Disclosure

All 20 defects documented in [`bug_reports/`](../bug_reports/) were responsibly disclosed to the respective upstream maintainers prior to publication.

| Target Library | Version Tested | Reported | Confirmed | Fixed Upstream | CVEs Assigned |
| --- | --- | ---: | ---: | ---: | ---: |
| **OpenFHE** | `v1.2.1` | 10 | 10 | 10 | 10 (`CVE-2024-50669`, `CVE-2025-28182`–`28193`) |
| **Microsoft SEAL** | `v4.1.2` | 3 | 3 | 3 | 0 (`microsoft/SEAL#719`, `#732`) |
| **HElib** | `v2.3.0` | 3 | 2 | 0 | 2 (`CVE-2025-28195`, `CVE-2025-28196`, `homenc/HElib#517`, `#518`, `#521`) |
| **TFHE** | `v1.0.1` | 4 | 0 | 0 | 0 (`tfhe/tfhe#271`) |
| **Total** | — | **20** | **15** | **13** | **12** |

## Intended Use & Safe Handling

- This artifact is released solely for **defensive security research, compiler/library quality assurance, and academic artifact reproduction**.
- To reproduce the evaluation reported in the paper, `scripts/build_deps.sh` builds pinned historical library releases (`OpenFHE v1.2.1`, `SEAL v4.1.2`, `HElib v2.3.0`, `TFHE v1.0.1`) inside an isolated local `third_party/` directory. Do **not** deploy these pinned historical versions in production systems—always use the latest patched upstream releases for production FHE workloads.

## Reporting Issues in Eidolon

If you discover a defect or security issue in Eidolon itself, please open an issue at [https://github.com/Wowblk/Eidolon/issues](https://github.com/Wowblk/Eidolon/issues).
