"""Durable GuardDog batch scans: one archive per network-isolated container.

Host orchestration only; package source stays inside containers and is never installed,
built or executed. Paths come from environment variables so no machine path is committed:

  KLTN_GD_RUN_DIR       run directory (default: current directory)
  KLTN_COLLECTION_DIR   VM collection run with data/processed/*.csv and data/raw/ (prepare)
  KLTN_PYPI_FETCH_DIR   output folder of scripts/fetch_manifest_pypi.py (prepare, optional)
  KLTN_GD_IMAGE         Docker image id (default: the pinned guarddog==3.2.0 image)
  KLTN_PROJECT_COMMIT   git commit of this repository used for the run (prepare)
  KLTN_SOURCE_SNAPSHOT  Datadog dataset commit of the malicious samples (prepare)
  KLTN_JOB_COUNT        optional check on the number of jobs (prepare)
  KLTN_OPERATOR         who started the run (prepare)

Actions: prepare (freeze jobs.json and config.json), pilot (first job of each group and
ecosystem), run (resumable; used by the systemd service) and status.
See docs/guarddog-batch.md.
"""

import argparse
import collections
import csv
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

RUN = Path(os.environ.get('KLTN_GD_RUN_DIR') or Path.cwd()).resolve()
BATCH_SIZE = 500
CONTAINER_TAG = 'kltn-gd-' + hashlib.sha256(RUN.name.encode()).hexdigest()[:10]
IMAGE = os.environ.get(
    'KLTN_GD_IMAGE', 'sha256:834c4bf16341f34019473f817141173e6f5704592577a4203f21579e6031011d')
ACTIVE_CONTAINER = None
TOTAL = 0
BATCHES = 0


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, indent=2, ensure_ascii=True) + '\n')
    os.replace(temp, path)


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read_csv(path):
    with path.open(newline='', encoding='utf-8') as source:
        return list(csv.DictReader(source))


def env_path(name, required=True):
    value = os.environ.get(name)
    if not value:
        if required:
            raise SystemExit(f'{name} must be set for prepare')
        return None
    return Path(value).resolve(strict=True)


def collection_jobs(collection):
    processed = collection / 'data/processed'
    raw_root = (collection / 'data/raw').resolve()
    inputs = {name: sha256(processed / name) for name in (
        'selected_malicious_downloads.csv', 'npm_candidates_downloads.csv')}
    rows = []
    for row in read_csv(processed / 'selected_malicious_downloads.csv'):
        rows.append(('datadog_malicious', row['eco'], row['pkg'], row['ver'], row, raw_root))
    for row in read_csv(processed / 'npm_candidates_downloads.csv'):
        rows.append(('npm_candidate_unknown', row['ecosystem'], row['package'], row['version'],
                     row, raw_root))
    return rows, inputs


def pypi_fetch_jobs(fetch):
    results = read_csv(fetch / 'fetch_results.csv')
    bad = [r['sample_id'] for r in results if not r['status'].startswith('ok')]
    if bad:
        raise SystemExit(f'PyPI fetch has {len(bad)} failed rows; rerun the fetch first')
    inputs = {'pypi_fetch_results.csv': sha256(fetch / 'fetch_results.csv')}
    manifest = fetch / 'input/benign_pypi_manifest.csv'
    if manifest.exists():
        inputs['benign_pypi_manifest.csv'] = sha256(manifest)
    rows = []
    for row in results:
        row = {**row, 'download_status': 'downloaded', 'artifact_path': str(fetch / row['path']),
               'sha256': row['sha256_actual']}
        rows.append(('pypi_candidate_unknown', 'pypi', row['package'], row['version'], row,
                     (fetch / 'raw').resolve()))
    return rows, inputs


def prepare():
    global TOTAL, BATCHES
    if (RUN / 'jobs.json').exists():
        print('Existing frozen job list retained')
        return
    collection = env_path('KLTN_COLLECTION_DIR')
    fetch = env_path('KLTN_PYPI_FETCH_DIR', required=False)
    rows, inputs = collection_jobs(collection)
    if fetch:
        extra, extra_inputs = pypi_fetch_jobs(fetch)
        rows += extra
        inputs.update(extra_inputs)
    jobs = []
    for group, ecosystem, package, version, row, root in rows:
        if row['download_status'] != 'downloaded':
            raise SystemExit(f'not downloaded: {ecosystem}:{package}@{version}')
        path = Path(row['artifact_path']).resolve(strict=True)
        if not path.is_relative_to(root):
            raise SystemExit(f'archive outside its collection root: {path}')
        if group == 'pypi_candidate_unknown' and sha256(path) != row['sha256'].lower():
            raise SystemExit(f'hash mismatch: {path}')
        if ecosystem == 'npm' and package.startswith('@') and '@' in package[1:]:
            scope, name = package[1:].split('@', 1)
            package = '@' + scope + '/' + name
        jobs.append({
            'index': len(jobs) + 1, 'batch': len(jobs) // BATCH_SIZE + 1,
            'sample_id': f'{ecosystem}:{package}@{version}',
            'ecosystem': ecosystem, 'package': package, 'version': version,
            'archive_path': str(path), 'sha256': row['sha256'], 'group': group,
            'source_label': 'malicious' if group == 'datadog_malicious' else 'unknown',
        })
    if len({j['sample_id'] for j in jobs}) != len(jobs):
        raise SystemExit('duplicate sample_id in job list')
    expected = os.environ.get('KLTN_JOB_COUNT')
    if expected and int(expected) != len(jobs):
        raise SystemExit(f'expected {expected} jobs, found {len(jobs)}')
    TOTAL = len(jobs)
    BATCHES = math.ceil(TOTAL / BATCH_SIZE)
    atomic_json(RUN / 'jobs.json', jobs)
    config = {
        'run_id': RUN.name, 'created_at': now(), 'mode': 'exploratory offline source-only scan',
        'operator': os.environ.get('KLTN_OPERATOR', 'UNRECORDED'),
        'batch_size': BATCH_SIZE, 'total_batches': BATCHES, 'total_samples': TOTAL,
        'guarddog_version': '3.2.0', 'docker_image_id': IMAGE,
        'worker_sha256': sha256(RUN / 'bootstrap/scan_worker.py'),
        'driver_sha256': sha256(Path(__file__)),
        'dataset_run': collection.name, 'pypi_fetch_run': fetch.name if fetch else None,
        'jobs_sha256': sha256(RUN / 'jobs.json'), 'selection_inputs': inputs,
        'source_snapshot': os.environ.get('KLTN_SOURCE_SNAPSHOT', 'UNRECORDED'),
        'project_commit': os.environ.get('KLTN_PROJECT_COMMIT', 'UNRECORDED'),
        'scanner_timeout_seconds': 120, 'container_timeout_seconds': 180,
        'limits': {'cpu': 1, 'memory_mib': 1024, 'pids': 128, 'unpacked_mib': 128,
                   'single_file_mib': 32, 'source_files': 5000},
        'network': 'none', 'kernel_sandbox_required': True, 'metadata_rules_enabled': False,
        'decision_rule': 'UNSELECTED; preserve raw risk score/label; no binary predictions',
        'package_install_build_or_execution': False,
        'notes': ['No train/validation/test split or threshold changed.',
                  'Dataset package_info sidecars excluded from analysis input.',
                  'Source labels kept separately; unknown candidates are not negative ground truth.'],
    }
    atomic_json(RUN / 'config.json', config)
    atomic_json(RUN / 'progress.json', {'state': 'prepared', 'total': TOTAL,
                                       'processed': 0, 'updated_at': now()})
    for batch in range(1, BATCHES + 1):
        root = RUN / 'batches' / f'batch-{batch:03d}'
        atomic_json(root / 'manifest.json', [j for j in jobs if j['batch'] == batch])
        (root / 'raw').mkdir(exist_ok=True)
    print(f'Prepared {BATCHES} batches of up to {BATCH_SIZE} samples ({TOTAL} total)')


def stop_handler(signum, frame):
    if ACTIVE_CONTAINER:
        subprocess.run(['sudo', '-n', 'docker', 'rm', '-f', ACTIVE_CONTAINER],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    raise SystemExit(128 + signum)


def scan(job, pilot=False):
    global ACTIVE_CONTAINER
    start = time.monotonic()
    tag = 'pilot' if pilot else 'scan'
    name = f'{CONTAINER_TAG}-{tag}-{job["index"]:05d}'
    ACTIVE_CONTAINER = name
    # Only remove an abandoned container with this run's exact owned name.
    subprocess.run(['sudo', '-n', 'docker', 'rm', '-f', name],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    command = [
        'sudo', '-n', 'docker', 'run', '--rm', '--name', name,
        '--label', f'kltn.run_id={RUN.name}', '--user', '1000:1000',
        '--network', 'none', '--read-only', '--memory', '1g', '--memory-swap', '1g',
        '--cpus', '1', '--pids-limit', '128', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--ulimit', 'nofile=1024:1024',
        '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777',
        '--tmpfs', '/work:rw,noexec,nosuid,nodev,size=384m,mode=1777',
        '--mount', f'type=bind,src={job["archive_path"]},dst=/input/sample,readonly',
        '--mount', f'type=bind,src={RUN}/bootstrap/scan_worker.py,dst=/opt/scan_worker.py,readonly',
        IMAGE, 'python', '/opt/scan_worker.py', '--ecosystem', job['ecosystem'],
        '--sha256', job['sha256'],
    ]
    try:
        process = subprocess.run(command, capture_output=True, timeout=180)
        if process.returncode:
            raise RuntimeError(f'container exit {process.returncode}: '
                               + process.stderr.decode(errors='replace')[-4096:])
        if len(process.stdout) > 20 * 1024**2:
            raise ValueError('container output exceeds 20 MiB')
        result = json.loads(process.stdout)
        if result.get('scanner_status') not in ('completed', 'error'):
            raise ValueError('unexpected worker result')
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        result = {'scanner_status': 'error', 'error': {'type': type(exc).__name__,
                                                    'message': str(exc)}}
    finally:
        subprocess.run(['sudo', '-n', 'docker', 'rm', '-f', name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        ACTIVE_CONTAINER = None
    root = RUN / 'pilot' if pilot else RUN / 'batches' / f'batch-{job["batch"]:03d}' / 'raw'
    raw_path = root / f'{job["index"]:05d}.json'
    atomic_json(raw_path, result)
    record = {key: job[key] for key in ('index', 'batch', 'sample_id', 'ecosystem', 'package',
                                       'version', 'sha256', 'group', 'source_label')}
    record.update({
        'method': 'guarddog', 'method_version': '3.2.0', 'run_id': RUN.name,
        'scanner_status': result['scanner_status'],
        'status': 'inconclusive' if result['scanner_status'] == 'completed' else 'error',
        'label': None, 'score': result.get('risk_score'), 'risk_label': result.get('risk_label'),
        'evidence': result.get('evidence', []), 'error': result.get('error'),
        'threat_findings': result.get('threat_findings', 0),
        'capability_findings': result.get('capability_findings', 0),
        'coverage': result.get('coverage', {}), 'latency_ms': round((time.monotonic() - start) * 1000),
        'input_tokens': 0, 'output_tokens': 0, 'retry_count': 0,
        'raw_result': str(raw_path.relative_to(RUN)), 'completed_at': now(),
    })
    return record


def read_records(path):
    if not path.exists():
        return []
    records = []
    valid_length = 0
    with path.open('rb') as stream:
        lines = stream.readlines()
    for index, line in enumerate(lines):
        try:
            record = json.loads(line)
        except (ValueError, UnicodeError):
            if index != len(lines) - 1:
                raise ValueError(f'Corrupt record inside {path}') from None
            break
        records.append(record)
        valid_length += len(line)
    if valid_length != path.stat().st_size:
        shutil.copy2(path, path.with_suffix('.interrupted.jsonl'))
        with path.open('r+b') as stream:
            stream.truncate(valid_length)
    return records


def batch_sizes():
    return {b: min(BATCH_SIZE, TOTAL - (b - 1) * BATCH_SIZE) for b in range(1, BATCHES + 1)}


def summaries(records, state, current_batch=None):
    progress = {
        'run_id': RUN.name, 'state': state, 'updated_at': now(), 'total': TOTAL,
        'processed': len(records), 'remaining': TOTAL - len(records),
        'scanner_completed': sum(r['scanner_status'] == 'completed' for r in records),
        'scan_errors': sum(r['scanner_status'] != 'completed' for r in records),
        'risk_labels': dict(collections.Counter(r.get('risk_label') or 'no_score' for r in records)),
        'samples_with_threat_findings': sum(r.get('threat_findings', 0) > 0 for r in records),
        'current_batch': current_batch,
        'completed_batches': [b for b in range(1, BATCHES + 1)
                              if sum(r['batch'] == b for r in records) == batch_sizes()[b]],
        'label_mapping': 'No binary rule selected; statuses do not equal source labels',
    }
    atomic_json(RUN / 'progress.json', progress)
    atomic_json(RUN / 'summary.json', progress)
    for batch in range(1, BATCHES + 1):
        rows = [r for r in records if r['batch'] == batch]
        root = RUN / 'batches' / f'batch-{batch:03d}'
        size = batch_sizes()[batch]
        metrics = {'batch': batch, 'selected': size, 'processed': len(rows),
                   'state': 'completed' if len(rows) == size else 'pending' if not rows else 'running',
                   'scanner_completed': sum(r['scanner_status'] == 'completed' for r in rows),
                   'scan_errors': sum(r['scanner_status'] != 'completed' for r in rows),
                   'risk_labels': dict(collections.Counter(r.get('risk_label') or 'no_score' for r in rows)),
                   'samples_with_threat_findings': sum(r.get('threat_findings', 0) > 0 for r in rows)}
        atomic_json(root / 'metrics.json', metrics)
    if state == 'completed':
        atomic_json(RUN / 'COMPLETED.json', progress)


def run(pilot=False):
    global TOTAL, BATCHES
    jobs = json.loads((RUN / 'jobs.json').read_text())
    TOTAL = len(jobs)
    BATCHES = math.ceil(TOTAL / BATCH_SIZE)
    config = json.loads((RUN / 'config.json').read_text())
    assert sha256(RUN / 'jobs.json') == config['jobs_sha256']
    assert sha256(RUN / 'bootstrap/scan_worker.py') == config['worker_sha256']
    assert sha256(Path(__file__)) == config['driver_sha256']
    if pilot:
        firsts = {}
        for job in jobs:
            firsts.setdefault((job['group'], job['ecosystem']), job)
        for job in firsts.values():
            record = scan(job, pilot=True)
            print(json.dumps({k: record.get(k) for k in ('sample_id', 'scanner_status', 'score',
                              'risk_label', 'threat_findings', 'coverage', 'error')}), flush=True)
            if record['scanner_status'] != 'completed':
                raise RuntimeError('Pilot failed; batch queue not started')
        return
    records = []
    for batch in range(1, BATCHES + 1):
        records.extend(read_records(RUN / 'batches' / f'batch-{batch:03d}' / 'predictions.jsonl'))
    seen = {r['index'] for r in records}
    assert len(seen) == len(records)
    for record in records:
        assert record['sample_id'] == jobs[record['index'] - 1]['sample_id']
    summaries(records, 'running')
    for job in jobs:
        if job['index'] in seen:
            continue
        if shutil.disk_usage(RUN).free < 3 * 1024**3:
            summaries(records, 'paused_low_disk', job['batch'])
            raise RuntimeError('Less than 3 GiB free; stopping scan')
        if (job['index'] - 1) % BATCH_SIZE == 0:
            print(f'{now()} START batch {job["batch"]:03d}/{BATCHES:03d}', flush=True)
        record = scan(job)
        path = RUN / 'batches' / f'batch-{job["batch"]:03d}' / 'predictions.jsonl'
        with path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(record, ensure_ascii=True) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        records.append(record)
        seen.add(job['index'])
        summaries(records, 'running', job['batch'])
        print(f'{now()} {job["index"]}/{TOTAL} batch={job["batch"]:03d} '
              f'{record["sample_id"]} scanner={record["scanner_status"]} '
              f'risk={record["risk_label"]} score={record["score"]}', flush=True)
    summaries(records, 'completed')
    print(f'{now()} ALL BATCHES FINISHED', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('prepare', 'pilot', 'run', 'status'))
    action = parser.parse_args().action
    if action == 'prepare':
        prepare()
    elif action == 'status':
        print((RUN / 'progress.json').read_text())
    else:
        signal.signal(signal.SIGTERM, stop_handler)
        signal.signal(signal.SIGINT, stop_handler)
        with (RUN / 'driver.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run(pilot=action == 'pilot')
