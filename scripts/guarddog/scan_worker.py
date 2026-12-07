"""One archive per network-isolated container. Never execute package code."""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path, PurePosixPath

MAX_BYTES = 128 * 1024**2
MAX_FILE = 32 * 1024**2
MAX_FILES = 5000
MAX_JSON = 8 * 1024**2


class LimitError(ValueError):
    pass


class Extractor:
    def __init__(self):
        self.bytes = 0
        self.files = 0
        self.excluded = []
        self.paths = set()

    def target(self, root, name, size):
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or '\\' in name or '\0' in name:
            raise LimitError('unsafe archive path')
        if not path.parts:
            return None
        if path.name.startswith('package_info-') and path.suffix == '.json':
            self.excluded.append(name)
            return None
        if size < 0 or size > MAX_FILE:
            raise LimitError('member exceeds 32 MiB limit')
        self.bytes += size
        self.files += 1
        if self.bytes > MAX_BYTES or self.files > MAX_FILES:
            raise LimitError('archive exceeds 128 MiB / 5000 file limit')
        dest = root.joinpath(*path.parts)
        if not dest.resolve().is_relative_to(root.resolve()):
            raise LimitError('archive escapes extraction root')
        if str(dest) in self.paths:
            raise LimitError('duplicate archive member')
        self.paths.add(str(dest))
        dest.parent.mkdir(parents=True, exist_ok=True)
        return dest

    def copy(self, stream, target, expected):
        copied = 0
        with target.open('xb') as output:
            while chunk := stream.read(min(1024 * 1024, expected - copied + 1)):
                copied += len(chunk)
                if copied > expected:
                    raise LimitError('member larger than declared size')
                output.write(chunk)
        if copied != expected:
            raise LimitError('member size mismatch')

    def extract(self, source, root):
        root.mkdir(parents=True, exist_ok=True)
        if zipfile.is_zipfile(source):
            with zipfile.ZipFile(source) as archive:
                entries = archive.infolist()
                if len(entries) > MAX_FILES * 2:
                    raise LimitError('too many zip members')
                for item in entries:
                    mode = (item.external_attr >> 16) & 0o170000
                    if stat.S_ISLNK(mode):
                        raise LimitError('zip symlink not allowed')
                    if item.is_dir():
                        continue
                    dest = self.target(root, item.filename, item.file_size)
                    if dest is not None:
                        with archive.open(item, pwd=b'infected') as stream:
                            self.copy(stream, dest, item.file_size)
        else:
            with tarfile.open(source, mode='r:*') as archive:
                for item in archive:
                    if item.isdir():
                        continue
                    if not item.isfile() or item.issparse():
                        raise LimitError('tar link, sparse file, or special member not allowed')
                    dest = self.target(root, item.name, item.size)
                    if dest is not None:
                        with archive.extractfile(item) as stream:
                            self.copy(stream, dest, item.size)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ecosystem', choices=('npm', 'pypi'), required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    start = time.monotonic()
    result = {'scanner_status': 'error', 'error': None, 'analysis_scope': 'offline-source-only'}
    try:
        source = Path('/input/sample')
        with source.open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != args.sha256:
            raise ValueError('input SHA-256 mismatch')
        extractor = Extractor()
        root = Path('/work/source')
        extractor.extract(source, root)
        # Some dataset ZIPs wrap a single wheel/tarball rather than extracted code.
        nested_count = 0
        for depth in range(2):
            files = [p for p in root.rglob('*') if p.is_file()]
            archives = [p for p in files if p.name.endswith(('.tgz', '.tar.gz', '.whl', '.zip'))]
            source_files = [p for p in files if p.suffix in ('.py', '.js', '.cjs', '.mjs', '.ts')]
            if source_files or not archives:
                break
            for archive in archives:
                destination = root / f'_inner_{depth}_{nested_count}'
                extractor.extract(archive, destination)
                nested_count += 1
            if nested_count:
                break
        files = [p for p in root.rglob('*') if p.is_file()]
        result['coverage'] = {
            'extracted_files': len(files), 'unpacked_bytes': extractor.bytes,
            'dataset_sidecars_excluded': extractor.excluded,
            'nested_archives_extracted': nested_count, 'metadata_rules_enabled': False,
            'source_files_by_extension': {
                ext: sum(p.suffix == ext for p in files)
                for ext in ('.py', '.js', '.mjs', '.cjs', '.ts')},
        }
        if not files:
            raise ValueError('no source files extracted')
        with Path('/work/scanner.json').open('wb') as out, Path('/work/scanner.stderr').open('wb') as err:
            process = subprocess.run(
                ['guarddog', args.ecosystem, 'scan', str(root), '--output-format=json', '--sandbox'],
                stdout=out, stderr=err, timeout=120, env={**os.environ, 'TMPDIR': '/work/tmp'},
            )
        result['scanner_exit_code'] = process.returncode
        stderr = Path('/work/scanner.stderr').read_text(errors='replace')
        result['scanner_stderr'] = stderr[-32768:]
        output = Path('/work/scanner.json')
        if output.stat().st_size > MAX_JSON:
            raise LimitError('scanner JSON exceeds 8 MiB')
        raw = json.loads(output.read_text())
        if not isinstance(raw, dict) or 'results' not in raw:
            raise ValueError('unexpected GuardDog JSON structure')
        result['guarddog'] = raw
        findings = raw.get('results', {})
        if not isinstance(findings, dict):
            raise ValueError('GuardDog results is not a dictionary')
        errors = raw.get('errors') or {}
        score = raw.get('risk_score') or {}
        result['risk_score'] = score.get('score') if isinstance(score, dict) else score
        result['risk_label'] = score.get('label') if isinstance(score, dict) else None
        result['threat_findings'] = sum(len(v) for k, v in findings.items()
                                        if k.startswith('threat-') and isinstance(v, list))
        result['capability_findings'] = sum(len(v) for k, v in findings.items()
                                            if k.startswith('capability-') and isinstance(v, list))
        result['evidence'] = [dict(item, rule=rule) for rule, matches in findings.items()
                              if isinstance(matches, list) for item in matches if isinstance(item, dict)]
        if process.returncode or errors:
            result['error'] = {'type': 'scanner_error', 'details': errors, 'exit_code': process.returncode}
        else:
            result['scanner_status'] = 'completed'
    except subprocess.TimeoutExpired:
        result['error'] = {'type': 'timeout', 'message': 'GuardDog exceeded 120 seconds'}
    except Exception as exc:
        result['error'] = {'type': type(exc).__name__, 'message': str(exc)}
    result['latency_ms'] = round((time.monotonic() - start) * 1000)
    print(json.dumps(result, ensure_ascii=True))


if __name__ == '__main__':
    Path('/work/tmp').mkdir(exist_ok=True)
    main()
