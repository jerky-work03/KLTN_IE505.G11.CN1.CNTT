import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path

root = Path(importlib.util.find_spec('guarddog').origin).parent
files = {}
for path in sorted(root.rglob('*')):
    if path.is_file() and path.suffix in ('.py', '.yar', '.yara', '.yaml', '.yml', '.json'):
        files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps({'guarddog_version': importlib.metadata.version('guarddog'),
                  'source_and_rules_hashes': files,
                  'source_and_rules_combined_sha256': hashlib.sha256(
                      json.dumps(files, sort_keys=True).encode()).hexdigest(),
                  'dependency_freeze': Path('/opt/guarddog-requirements.freeze.txt').read_text()},
                 indent=2))
