

## Prevention (simulated)

All values below are measured from `logs/audit.jsonl`.

- Events: 20000
- Attack flows seen through each source's first block, by actual class: Bot: 0, DDoS: 41, DoS GoldenEye: 4, DoS Hulk: 33, DoS Slowhttptest: 1, DoS slowloris: 2, FTP-Patator: 0, Infiltration: 0, PortScan: 27, SSH-Patator: 0, Web Attack: 1
- Attack flows from already-blocked sources after a block: 3655/3763 (97.13%)
- Distinct sources blocked: 111
- False blocks (blocked sources with mostly benign recorded traffic): 91
- Benign flows from blocked sources: 7659
- Allowlist saves: 0
- Peak simultaneous simulated blocklist size: 46

### Actions

| Action | Count |
| :--- | ---: |
| BLOCK | 3991 |
| FLAG | 107 |
| LOG | 15902 |

![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)

### Limitations

Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.
