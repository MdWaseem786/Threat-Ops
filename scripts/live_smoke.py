"""In-process end-to-end smoke test for the ThreatOps live demo HTTP/SSE stack."""
import json
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app_live.server import AccessPolicy, LiveHTTPServer
from src.config import load_config
from src.live_demo.runtime import LiveDemoRuntime
from src.prevention.enforcer import DryRunEnforcer


def run_smoke() -> int:
    cfg = load_config()
    expected_delay = float(cfg["live_demo"]["delays_seconds"]["HIGH"])

    with tempfile.TemporaryDirectory() as td:
        actions_log = str(Path(td) / "live_actions.jsonl")
        runtime = LiveDemoRuntime(
            config=cfg,
            enforcer=DryRunEnforcer(),
            source_mode="replay",
            live_actions_path=actions_log,
            audit_path=None,
        )
        server = LiveHTTPServer(("127.0.0.1", 0), runtime=runtime, policy=AccessPolicy())
        port = int(server.server_address[1])
        base_url = f"http://127.0.0.1:{port}"

        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        seen = {"log": False, "alert": False, "countdown": False, "block": False}
        alert_time = None
        block_time = None
        sse_done = threading.Event()
        sse_error = []

        def _read_sse():
            nonlocal alert_time, block_time
            try:
                req = urllib.request.Request(f"{base_url}/api/stream")
                with urllib.request.urlopen(req, timeout=25) as resp:
                    ev_type = None
                    for raw_line in resp:
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event: "):
                            ev_type = line[7:].strip()
                        elif line.startswith("data: "):
                            payload = json.loads(line[6:])
                            if ev_type == "log":
                                seen["log"] = True
                            elif ev_type == "alert":
                                if not seen["alert"]:
                                    alert_time = time.monotonic()
                                seen["alert"] = True
                            elif ev_type == "countdown":
                                seen["countdown"] = True
                            elif ev_type == "action" and payload.get("action") == "BLOCK":
                                block_time = time.monotonic()
                                seen["block"] = True
                                sse_done.set()
                                return
                        if sse_done.is_set():
                            return
            except Exception as exc:
                if not sse_done.is_set():
                    sse_error.append(str(exc))
                    sse_done.set()

        try:
            sse_thread = threading.Thread(target=_read_sse, daemon=True)
            sse_thread.start()
            time.sleep(0.3)

            launch_req = urllib.request.Request(
                f"{base_url}/api/launch",
                data=json.dumps({"attack": "DDoS"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(launch_req, timeout=5) as resp:
                launch_resp = json.loads(resp.read().decode("utf-8"))
            print("Launched:", launch_resp)

            if not sse_done.wait(timeout=20):
                print("FAIL: timed out waiting for SSE events:", seen)
                return 1
            if sse_error:
                print("FAIL: SSE error:", sse_error)
                return 1
            if not all(seen.values()):
                print("FAIL: missing expected SSE events:", seen)
                return 1

            elapsed = (block_time - alert_time) if (alert_time is not None and block_time is not None) else 0.0
            if elapsed + 0.05 < expected_delay:
                print(f"FAIL: BLOCK fired too early ({elapsed:.2f}s < {expected_delay:.2f}s)")
                return 1

            print(f"SMOKE_OK: seen={seen}, alert_to_block={elapsed:.2f}s (delay={expected_delay:.2f}s)")
            return 0
        finally:
            sse_done.set()
            runtime.stop()
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    sys.exit(run_smoke())
