

## Prevention (simulated)

All values below are measured from `logs/audit.jsonl`.

- Events: 20000
- Attack flows seen through each source's first block, by actual class: Bot: 0, DDoS: 59, DoS GoldenEye: 1, DoS Hulk: 25, DoS Slowhttptest: 1, DoS slowloris: 1, FTP-Patator: 2, Infiltration: 0, PortScan: 20, SSH-Patator: 1, Web Attack: 0
- Attack flows from already-blocked sources after a block: 3703/3812 (97.14%)
- Distinct sources blocked: 111
- False blocks (blocked sources with mostly benign recorded traffic): 91
- Benign flows from blocked sources: 7548
- Allowlist saves: 0
- Peak simultaneous simulated blocklist size: 45

### Actions

| Action | Count |
| :--- | ---: |
| BLOCK | 4038 |
| FLAG | 100 |
| LOG | 15862 |

![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)

### Limitations

Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.
