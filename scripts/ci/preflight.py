#!/usr/bin/env python3
"""EdgeGuard accepted-source gate (stdlib only; no product code execution).

This is a source-control check, not a deployment/runtime acceptance test.
"""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tokenize

ROOT = Path(__file__).resolve().parents[2]
BASE = "stage1db/p1-product-candidate/"
MODULES = frozenset({
    "EdgeGuard_Normal_Runtime_20261023",
    "EdgeGuard_Integrated_Runtime_20261023",
    "EdgeGuard_D3_Event_Bridge_20261023",
    "EdgeGuard_D3_Human_Review_20261023",
    "EdgeGuard_Review_State_Projection_20261023",
    "EdgeGuard_Delivery_Baseline_20261023",
    "EdgeGuard_D2_Live_Incremental_Candidate_20261021",
    "EdgeGuard_D2_Shadow_Replay_Candidate_20261021",
    "EdgeGuard_E2E01_HostNet_V22_Candidate_20261019",
    "EdgeGuard_E2E02A_ModbusResponseLoss_ContractFix_V12_20261021",
})
CONTROL_FILES = frozenset({
    ".gitignore", "README.md",
    "LICENSE", "THIRD_PARTY_NOTICES.md",
    "gateway/queue-3.8.5.patch", "gateway/README.md", "gateway/LICENSE",
    ".github/workflows/edgeguard-quality.yml",
    "scripts/ci/preflight.py", "scripts/ci/isolated.py",
    "tools/verify_delivery.py", "docs/CI_GATES.md",
    "deployment/README.md", "deployment/compose.yaml",
    "deployment/config.example.env",
    "stage1db/e2-multidevice-candidate/EdgeGuard_E201_DualDevice_Gateway_Test_v1_2.py",
    "stage1db/v19-tools/edgeguard_unified_fault_demo.py",
})
# Do not silently lose any file from the first independently verified snapshot.
# Legitimate removals require updating this inventory and human PR review.
BASELINE_INVENTORY = frozenset({
    ".gitignore",
    "README.md",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/README.md",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/REVIEW.md",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/bridge_view.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_api.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_online_console.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_review.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_unified_api.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/reference/d3_model_frozen_adapter.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/tests/test_event_bridge.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/README.md",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/REVIEW.md",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/edgeguard_review.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/install.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/tests/pinned_bridge_fixture.py",
    "stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/tests/test_review.py",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/EVIDENCE_AND_RELEASE.md",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/OPERATOR_RUNBOOK.md",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/PRODUCT_ARCHITECTURE.md",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/README.md",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/baseline_check.py",
    "stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023/tests/test_baseline.py",
    "stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/README.md",
    "stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/REVIEW.md",
    "stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py",
    "stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py",
    "stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/tests/test_integration_contracts.py",
    "stage1db/p1-product-candidate/EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py",
    "stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023/README.md",
    "stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023/REVIEW.md",
    "stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023/patch.py",
    "stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023/tests/test_patch.py",
    "stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023/tests/test_projection.py",
})

PINS = {
    "gateway/queue-3.8.5.patch": "0c01507c7dacb4d8f9db047ff643814bdca865527c13dcde89ea6428bb688526",
    BASE + "EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py":
        "6a3dcd66e157637f0733044b46a673cb37bb32df39478d13238192e9c239ba29",
    BASE + "EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py":
        "563be3a0c7c1ef279de365f0aaaf249ff791cae0435ad23e25bb1366bf9a413c",
    BASE + "EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py":
        "18034e95a9408cc43c07859f43664bdf0b76ffec90aabddf44c111561058cc13",
    BASE + "EdgeGuard_D3_Event_Bridge_20261023/bridge_view.py":
        "574f04d7a93321e66956f8254b0b2f2df3feb38cf919d4104e8693039924f901",
}
REQUIRED_TESTS = frozenset({
    BASE + "EdgeGuard_D3_Event_Bridge_20261023/tests/test_event_bridge.py",
    BASE + "EdgeGuard_D3_Human_Review_20261023/tests/test_review.py",
    BASE + "EdgeGuard_D3_Human_Review_20261023/tests/pinned_bridge_fixture.py",
    BASE + "EdgeGuard_Delivery_Baseline_20261023/tests/test_baseline.py",
    BASE + "EdgeGuard_Integrated_Runtime_20261023/tests/test_integration_contracts.py",
    BASE + "EdgeGuard_Review_State_Projection_20261023/tests/test_patch.py",
    BASE + "EdgeGuard_Review_State_Projection_20261023/tests/test_projection.py",
    BASE + "EdgeGuard_Normal_Runtime_20261023/tests/test_sqlite_contention.py",
    BASE + "EdgeGuard_E2E01_HostNet_V22_Candidate_20261019/tests/test_telemetry_counts.py",
    "tools/opencem/test_replay.py",
})
BAD_NAMES = re.compile(r"(^|/)(?:\.env(?:\..*)?|\.git|private|secrets?|credentials?|sessions?|artifacts?|logs?|runtime-state|__pycache__)(?:/|$)", re.I)
BAD_SUFFIXES = (
    ".sqlite", ".sqlite3", ".db", ".log", ".pem", ".key", ".p12",
    ".pfx", ".secret", ".gguf", ".safetensors", ".onnx", ".pt", ".pth",
    ".zip", ".tar", ".gz", ".zst", ".pdf", ".docx", ".bak",
)
SENSITIVE = {
    "PERSONAL_PATH": re.compile(r"(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+|/home/(?!\$|<)[A-Za-z0-9_.-]+/)"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "TOKEN_FORMAT": re.compile(r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"),
    "CREDENTIAL_LITERAL": re.compile(
        r"""(?i)\b(?:api_key|access_token|secret_key|client_secret|password|passwd|jwt_secret)\s*[:=]\s*['"][^'"]+['"]"""
    ),
}

def allowed(path: str) -> bool:
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or "\\" in path:
        return False
    if path in CONTROL_FILES:
        return True
    if p.parent == PurePosixPath("docs") and p.suffix == ".md":
        return True
    if p.parent in (PurePosixPath("tools/product"), PurePosixPath("tools/opencem")) and p.suffix == ".py":
        return True
    if path in {BASE + "EdgeGuard_D3_Event_Bridge_20261023/assets/" + name
                for name in ("app.js", "index.html", "styles.css")}:
        return True
    if not path.startswith(BASE):
        return False
    relative = path[len(BASE):]
    parts = relative.split("/")
    return (
        len(parts) >= 2 and parts[0] in MODULES
        and Path(path).suffix in (".py", ".md")
    )

def main() -> int:
    errors: list[str] = []
    result = subprocess.run(
        ["git", "ls-files", "--stage", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    )
    tracked: set[str] = set()
    py_count = 0
    for item in result.stdout.split(b"\0"):
        if not item:
            continue
        meta, sep, pathname = item.partition(b"\t")
        if not sep:
            errors.append("INVALID_GIT_INDEX_ENTRY")
            continue
        mode = meta.split(b" ", 1)[0]
        try:
            name = pathname.decode("utf-8")
        except UnicodeDecodeError:
            errors.append("NON_UTF8_TRACKED_PATH")
            continue
        if name in tracked:
            errors.append("DUPLICATE_INDEX_ENTRY " + name)
        tracked.add(name)
        if mode not in (b"100644", b"100755"):
            errors.append("SYMLINK_OR_SUBMODULE_OR_UNMERGED " + name)
            continue
        if not allowed(name):
            errors.append("OUT_OF_SCOPE " + name)
            continue
        if BAD_NAMES.search(name) or name.lower().endswith(BAD_SUFFIXES):
            errors.append("FORBIDDEN_PATH " + name)
            continue
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            errors.append("MISSING_OR_SYMLINK " + name)
            continue
        if path.stat().st_size > 1024 * 1024:
            errors.append("FILE_OVER_1MIB " + name)
            continue
        if name.endswith(".py"):
            py_count += 1
            try:
                with tokenize.open(path) as stream:
                    source = stream.read()
                ast.parse(source, filename=name)
            except (SyntaxError, UnicodeError, OSError) as exc:
                errors.append("PYTHON_PARSE_FAILED " + name + " " + type(exc).__name__)
                continue
        else:
            try:
                source = path.read_text(encoding="utf-8")
            except (UnicodeError, OSError):
                errors.append("TEXT_DECODE_FAILED " + name)
                continue
        for number, line in enumerate(source.splitlines(), 1):
            for label, pattern in SENSITIVE.items():
                if pattern.search(line):
                    errors.append(f"SENSITIVE_{label} {name}:{number}")
    for name in sorted(REQUIRED_TESTS | CONTROL_FILES | BASELINE_INVENTORY):
        if name not in tracked:
            errors.append("REQUIRED_FILE_MISSING " + name)
    for name, expected in PINS.items():
        path = ROOT / name
        if name not in tracked or not path.is_file() or path.is_symlink():
            errors.append("PINNED_FILE_MISSING " + name)
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            errors.append("ACCEPTED_SHA_MISMATCH " + name)
    print(f"P1_TRACKED_FILES={len(tracked)}")
    print(f"P1_PYTHON_PARSED={py_count}")
    print(f"P1_ACCEPTED_SHA_PINS={len(PINS)}")
    print(f"P1_ISSUES={len(errors)}")
    for error in errors:
        print("BLOCKED " + error)
    print("P1_PREFLIGHT=" + ("BLOCK" if errors else "PASS_LIMITED_STATIC"))
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
