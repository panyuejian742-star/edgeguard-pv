"""Verify an extracted source delivery and its optional existing WSL runtime."""

from argparse import ArgumentParser
import ast
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = Path('stage1db/p1-product-candidate')
RUNTIME_FILES = (
    BASE / 'EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py',
    BASE / 'EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py',
    BASE / 'EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py',
    BASE / 'EdgeGuard_E2E01_HostNet_V22_Candidate_20261019/tools/e2e01.py',
    BASE / 'EdgeGuard_E2E02A_ModbusResponseLoss_ContractFix_V12_20261021/tools/e2e02a.py',
    BASE / 'EdgeGuard_D2_Live_Incremental_Candidate_20261021/tools/d2_live.py',
    BASE / 'EdgeGuard_D2_Shadow_Replay_Candidate_20261021/tools/d2_shadow.py',
    Path('stage1db/e2-multidevice-candidate/EdgeGuard_E201_DualDevice_Gateway_Test_v1_2.py'),
    Path('stage1db/v19-tools/edgeguard_unified_fault_demo.py'),
) + tuple(BASE / 'EdgeGuard_D3_Event_Bridge_20261023' / name for name in (
    'bridge_view.py', 'edgeguard_d3_event_bridge.py', 'edgeguard_d3_api.py',
    'edgeguard_online_console.py', 'edgeguard_unified_api.py', 'edgeguard_review.py',
))


def file_sha(path):
    return sha256(path.read_bytes()).hexdigest()


def verify_manifest(path):
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if manifest.get('schema') != 'edgeguard.source_delivery.v1' or not manifest.get('files'):
        raise ValueError('The source manifest is missing or has an unsupported schema')
    for relative, expected in manifest['files'].items():
        name = PurePosixPath(relative)
        if name.is_absolute() or '..' in name.parts or '\\' in relative:
            raise ValueError('An unsafe path was found in the source manifest')
        source = ROOT
        for part in name.parts:
            source = source / part
            if source.is_symlink():
                raise ValueError('A delivery source path is a symbolic link')
        if not source.is_file() or source.stat().st_size != expected['bytes'] or file_sha(source) != expected['sha256']:
            raise ValueError('Source content differs from the manifest: ' + relative)
    actual = {str(item.relative_to(ROOT).as_posix()) for item in ROOT.rglob('*') if item.is_file()}
    if actual != set(manifest['files']):
        raise ValueError('The extracted tree contains missing or additional files')
    return {'files': len(actual), 'base_commit': manifest['base_commit'], 'manifest_sha256': file_sha(path)}


def execute(command):
    environment = os.environ.copy()
    environment.pop('PYTHONPATH', None)
    environment['PYTHONNOUSERSITE'] = '1'
    environment['EDGEGUARD_TEST_PROJECT_ROOT'] = str(ROOT)
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=90, env=environment)
    result = {'command': command, 'exit_code': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr}
    if proc.returncode:
        raise RuntimeError(json.dumps(result, ensure_ascii=False))
    return result


def verify_runtime(root):
    for relative in RUNTIME_FILES:
        source = root / relative
        if source.is_symlink() or not source.is_file() or source.read_bytes() != (ROOT / relative).read_bytes():
            raise ValueError('Installed runtime differs from this delivery: ' + str(relative))
    python = root / 'stage1db/.venv-modbus312/bin/python'
    operator = root / BASE / 'EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py'
    return {'matching_sources': len(RUNTIME_FILES), 'commands': [
        execute([str(python), '-B', str(operator), action]) for action in ('inspect', 'status')
    ]}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='A new directory for the verification receipt')
    parser.add_argument('--runtime-root', type=Path, help='Existing supervised WSL runtime, checked read-only')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    result = {'scope': 'EXTRACTED_SOURCE_AND_ISOLATED_TEST_FIXTURES', 'status': 'FAIL',
              'python': sys.version, 'source_root': str(ROOT)}
    try:
        result['manifest'] = verify_manifest(args.manifest)
        files = sorted(ROOT.rglob('*.py'))
        for path in files:
            ast.parse(path.read_text(encoding='utf-8'), filename=str(path.relative_to(ROOT)))
        result['python_sources_parsed'] = len(files)
        directories = sorted({path.parent for path in ROOT.rglob('test_*.py')})
        suites = []
        for directory in directories:
            checked = execute([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', str(directory), '-v'])
            match = re.search(r'Ran (\d+) tests?', checked['stderr'])
            if match is None:
                raise ValueError('The test command did not report its executed test count')
            checked['tests'] = int(match.group(1))
            suites.append(checked)
        result['suites'] = suites
        result['tests_run'] = sum(suite['tests'] for suite in suites)
        if args.runtime_root:
            result['runtime'] = verify_runtime(args.runtime_root.resolve(strict=True))
        result['status'] = 'PASS'
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, SyntaxError, subprocess.SubprocessError) as error:
        result['failure_type'] = type(error).__name__
        result['failure'] = str(error)
    finally:
        with (args.out / 'verification.json').open('x', encoding='utf-8') as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
    print(json.dumps({key: result[key] for key in ('status', 'tests_run') if key in result}))
    if result['status'] != 'PASS':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
