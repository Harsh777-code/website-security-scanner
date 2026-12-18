#!/usr/bin/env python3
"""Start the Website Security Scanner web application."""
import argparse
import ipaddress
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Website Security Scanner")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1, local only)")
    parser.add_argument("--port", type=int, default=8000, help="Port (default: 8000)")
    args = parser.parse_args()

    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback:
        print("WARNING: the scanner has no authentication. Binding to a non-loopback address lets anyone who can "
              "reach this port start scans from this machine. Only do this on a trusted network.", file=sys.stderr)

    try:
        import uvicorn
    except ImportError:
        print("uvicorn is not installed. Activate your virtual environment and run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    print(f"Website Security Scanner -> http://{args.host}:{args.port}  (Ctrl+C to stop)")
    uvicorn.run("app.main:create_app", factory=True, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
