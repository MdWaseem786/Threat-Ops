

## Prevention (simulated)

All values below are measured from `logs/audit.jsonl`.

- Events: 20000
- Attack flows seen through each source's first block, by actual class: Bot: 5, DDoS: 43, DoS GoldenEye: 0, DoS Hulk: 34, DoS Slowhttptest: 1, DoS slowloris: 0, FTP-Patator: 1, PortScan: 21, SSH-Patator: 1, Web Attack: 0
- Attack flows from already-blocked sources after a block: 3487/3592 (97.08%)
- Distinct sources blocked: 110
- False blocks (blocked sources with mostly benign recorded traffic): 90
- Benign flows from blocked sources: 7671
- Allowlist saves: 0
- Peak simultaneous simulated blocklist size: 44

### Actions

| Action | Count |
| :--- | ---: |
| BLOCK | 3818 |
| FLAG | 115 |
| LOG | 16067 |

![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)

### Limitations

Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.
