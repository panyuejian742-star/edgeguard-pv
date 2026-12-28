#!/usr/bin/env python3
"""Serve the checkout's console with a verified installed read-only backend."""

from argparse import ArgumentParser
from importlib import import_module
from pathlib import Path
import sys

BRIDGE_REL = Path("stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023")
CHECKOUT = Path(__file__).resolve().parents[2]
BACKEND_FILES = (
    "bridge_view.py",
    "edgeguard_online_console.py",
    "edgeguard_unified_api.py",
    "edgeguard_d3_api.py",
    "edgeguard_d3_event_bridge.py",
    "edgeguard_review.py",
)


def verified_backend(runtime_root):
    installed = runtime_root / BRIDGE_REL
    reference = CHECKOUT / BRIDGE_REL
    if not installed.is_dir() or installed.resolve(strict=True) != installed:
        raise ValueError("The installed backend must be a real directory under the runtime root")
    for name in BACKEND_FILES:
        path = installed / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != (reference / name).read_bytes():
            raise ValueError(f"The installed backend differs from this checkout: {name}")
    return installed


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--live-ledger", required=True, type=Path)
    parser.add_argument("--bridge-store", required=True, type=Path)
    parser.add_argument("--port", type=int, default=18775)
    args = parser.parse_args()
    try:
        root = args.runtime_root.resolve(strict=True)
        installed = verified_backend(root)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Console blocked: {error}\n")

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(installed))
    view = import_module("bridge_view")
    if Path(view.__file__).resolve(strict=True) != installed / "bridge_view.py":
        parser.exit(2, "Console blocked: unexpected backend import\n")

    # Only the static asset lookup changes for this process. The existing
    # server still checks source binding, evidence, review and HTTP access.
    view.orig.BASE = CHECKOUT / BRIDGE_REL
    sys.argv = [
        str(installed / "bridge_view.py"),
        "--project-root", str(root),
        "--live-ledger", str(args.live_ledger),
        "--bridge-store", str(args.bridge_store),
        "--port", str(args.port),
    ]
    view.main()


if __name__ == "__main__":
    main()
