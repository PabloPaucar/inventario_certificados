#!/usr/bin/env python3
from pathlib import Path
import json
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
errors = []

required = [
    'ansible.cfg',
    'requirements.yml',
    'playbooks/inventory-certificates-v1.yml',
    'roles/certificate_windows/tasks/main.yml',
    'roles/certificate_windows/files/collect_windows.ps1',
    'roles/certificate_linux_raw/tasks/main.yml',
    'roles/certificate_linux_raw/files/collect_linux.sh',
    'roles/certificate_publish/tasks/main.yml',
    'schemas/result.schema.json'
]

for relative in required:
    if not (root / relative).is_file():
        errors.append(f'Missing file: {relative}')

bash_file = root / 'roles/certificate_linux_raw/files/collect_linux.sh'
result = subprocess.run(['bash', '-n', str(bash_file)], capture_output=True, text=True)
if result.returncode:
    errors.append(result.stderr.strip())

try:
    json.loads((root / 'schemas/result.schema.json').read_text(encoding='utf-8'))
except Exception as exc:
    errors.append(f'Invalid JSON schema: {exc}')

ps_text = (root / 'roles/certificate_windows/files/collect_windows.ps1').read_text(encoding='utf-8')
for marker in ['Get-WebBinding', 'netsh.exe http show sslcert', 'ConvertTo-Json']:
    if marker not in ps_text:
        errors.append(f'PowerShell marker not found: {marker}')

if errors:
    print('\\n'.join(errors), file=sys.stderr)
    raise SystemExit(1)

print('Static project validation passed.')
