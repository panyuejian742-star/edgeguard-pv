#!/usr/bin/env python3
"""Export committed source and run the existing delivery verifier in isolation."""

from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path, help='A new receipt directory outside the checkout')
    args = parser.parse_args()
    output = args.out.resolve()
    if output.is_relative_to(ROOT) or output.exists():
        parser.error('--out must be a new directory outside the checkout')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    archive = subprocess.check_output(['git', 'archive', '--format=zip', 'HEAD'], cwd=ROOT)
    with TemporaryDirectory(prefix='edgeguard-ci-') as temporary:
        folder = Path(temporary)
        source = folder / 'source'
        source.mkdir()
        with ZipFile(BytesIO(archive)) as bundle:
            for item in bundle.infolist():
                name = PurePosixPath(item.filename)
                if name.is_absolute() or '..' in name.parts or '\\' in item.filename:
                    raise ValueError('Unsafe path in committed source archive')
                if item.is_dir():
                    continue
                mode = (item.external_attr >> 16) & 0o170000
                if mode not in (0, 0o100000):
                    raise ValueError('Only regular source files may be exported')
                target = source.joinpath(*name.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as stream:
                    stream.write(bundle.read(item))
        files = {}
        for item in sorted(source.rglob('*')):
            if item.is_file():
                data = item.read_bytes()
                files[item.relative_to(source).as_posix()] = {'sha256': sha256(data).hexdigest(), 'bytes': len(data)}
        manifest = folder / 'source-manifest.json'
        manifest.write_text(json.dumps({
            'schema': 'edgeguard.source_delivery.v1', 'base_commit': commit,
            'source_state': 'COMMITTED_GIT_ARCHIVE', 'files': files,
        }, indent=2) + '\n', encoding='utf-8')
        process = subprocess.run([
            sys.executable, '-B', str(source / 'tools/verify_delivery.py'),
            '--manifest', str(manifest), '--out', str(output),
        ], cwd=source, check=False)
        if output.is_dir():
            shutil.copyfile(manifest, output / 'source-manifest.json')
            if process.returncode and (output / 'verification.json').is_file():
                print((output / 'verification.json').read_text(encoding='utf-8'), file=sys.stderr)
        print(json.dumps({'commit': commit, 'exported_files': len(files), 'exit_code': process.returncode}))
        return process.returncode


if __name__ == '__main__':
    raise SystemExit(main())
