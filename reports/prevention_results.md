

## Prevention (simulated)

All values below are measured from `logs/audit.jsonl`.

- Events: 50000
- Attack flows seen through each source's first block, by actual class: Bot: 0, DDoS: 85, DoS GoldenEye: 0, DoS Hulk: 36, DoS Slowhttptest: 3, DoS slowloris: 1, FTP-Patator: 3, Infiltration: 0, PortScan: 28, SSH-Patator: 0, Web Attack: 0
- Attack flows from already-blocked sources after a block: 8381/8536 (98.18%)
- Distinct sources blocked: 164
- False blocks (blocked sources with mostly benign recorded traffic): 144
- Benign flows from blocked sources: 30122
- Allowlist saves: 0
- Peak simultaneous simulated blocklist size: 42

### Actions

| Action | Count |
| :--- | ---: |
| BLOCK | 8928 |
| FLAG | 240 |
| LOG | 40832 |

![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)

### Limitations

Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.
