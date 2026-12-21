"""Start the ThreatOps live demo HTTP/SSE server."""
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app_live.server import build_runtime_from_env, create_server


def main() -> None:
    try:
        runtime, policy, host, port = build_runtime_from_env()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    server = create_server(runtime=runtime, policy=policy, host=host, port=port)

    def _shutdown(_signum, _frame):
        runtime.stop()
        cleanup_fn = getattr(runtime.enforcer, "cleanup", None)
        if cleanup_fn is not None:
            cleanup_fn()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"ThreatOps Live Demo listening on http://{host}:{port} ({runtime.source_label}, {runtime.enforcement_label})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
        cleanup_fn = getattr(runtime.enforcer, "cleanup", None)
        if cleanup_fn is not None:
            cleanup_fn()
        server.server_close()


if __name__ == "__main__":
    main()
