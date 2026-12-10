

## Prevention (simulated)

All values below are measured from `logs/audit.jsonl`.

- Events: 1000
- Attack flows seen through each source's first block, by actual class: Bot: 0, DDoS: 21, DoS GoldenEye: 0, DoS Hulk: 3, DoS Slowhttptest: 0, DoS slowloris: 0, FTP-Patator: 0, PortScan: 0, SSH-Patator: 0, Web Attack: 0
- Attack flows from already-blocked sources after a block: 158/181 (87.29%)
- Distinct sources blocked: 24
- False blocks (blocked sources with mostly benign recorded traffic): 4
- Benign flows from blocked sources: 42
- Allowlist saves: 0
- Peak simultaneous simulated blocklist size: 23

### Actions

| Action | Count |
| :--- | ---: |
| BLOCK | 211 |
| FLAG | 5 |
| LOG | 784 |

![Cumulative simulated decisions over audit event order](figures/prevention_actions.png)

### Limitations

Addresses are simulated and come only from documentation ranges. The replay uses recorded CIC-IDS2017 test flows, not generated attack traffic. Flows are scored when they finish, so the first attack flow is never prevented. Enforcement is dry-run only; this is not production-ready.
