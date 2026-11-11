# ThreatOps Data Cleaning & Preparation Report

## 1. CIC-IDS2017 Dataset
- **Initial Raw Shape:** 2,830,743 rows, 79 columns
- **Final Cleaned Shape:** 2,498,185 rows, 72 columns
- **NaN / Inf Rows Dropped:** 2,867
- **Duplicate Rows Dropped:** 329,691
- **Constant Columns Dropped:** ['Bwd PSH Flags', 'Bwd URG Flags', 'Fwd Avg Bytes/Bulk', 'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk', 'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate']
- **Duplicate/Redundant Columns Dropped:** ['Fwd Header Length.1']
- **Identifier Columns Separated to Side Table:** ['Destination Port']

### Class Distribution Before vs. After Cleaning & Grouping
| Label | Raw Count | Cleaned Count | % of Cleaned | Evaluation Status |
| :--- | :--- | :--- | :--- | :--- |
| BENIGN | 2,273,097 | 2,072,444 | 82.96% | Evaluated |
| DoS Hulk | 231,073 | 172,846 | 6.92% | Evaluated |
| DDoS | 128,027 | 128,014 | 5.12% | Evaluated |
| PortScan | 158,930 | 90,694 | 3.63% | Evaluated |
| DoS GoldenEye | 10,293 | 10,286 | 0.41% | Evaluated |
| FTP-Patator | 7,938 | 5,931 | 0.24% | Evaluated |
| DoS slowloris | 5,796 | 5,385 | 0.22% | Evaluated |
| DoS Slowhttptest | 5,499 | 5,228 | 0.21% | Evaluated |
| SSH-Patator | 5,897 | 3,219 | 0.13% | Evaluated |
| Web Attack | 2,180 | 2,143 | 0.09% | Evaluated |
| Bot | 1,966 | 1,948 | 0.08% | Evaluated |
| Infiltration | 36 | 36 | 0.00% | Too few to evaluate (<50) |
| Heartbleed | 11 | 11 | 0.00% | Too few to evaluate (<50) |

> [!NOTE]
> Web Attack variants (Brute Force, XSS, Sql Injection) were normalized and merged into 'Web Attack'.
> Infiltration and Heartbleed contain under 50 samples after deduplication and are marked as 'too few to evaluate' to avoid unrepresentative metrics.
