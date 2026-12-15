"""Check portable core size, forbidden bundles, sensitive leaks and local Markdown links."""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parents[1]
SELF_PATH = Path(__file__).resolve()
FORBIDDEN_NAMES = {
    'huawei-logo.png',
    'cover_logo.png',
    'footer_strip.png',
    'template.pptx',
    'spec_example.yaml',
}
FORBIDDEN_EXTS = ('.pptx', '.ppt', '.pdf', '.zip', '.pyc')
TEXT_EXTS = {
    '.md', '.txt', '.py', '.js', '.cjs', '.mjs', '.ts',
    '.json', '.css', '.html', '.svg', '.drawio', '.yaml', '.yml',
}
SENSITIVE_RULES = [
    ('corporate-email', re.compile(r'@huawei\.com\b', re.I)),
    ('confidential-label', re.compile(r'Huawei\s+Confidential|华为保密信息|未经授权禁止扩散|内部公开', re.I)),
    ('local-user-path', re.compile(r'[A-Za-z]:\\Users\\|/Users/|/home/')),
    ('employee-id', re.compile(r'\b[a-zA-Z]\d{8}\b')),
    ('internal-process', re.compile(r'\bPDCP\b|\bTDR\b|四张地图')),
]


def _scan_root():
    if len(ROOT.parents) >= 2 and (ROOT.parents[1] / '.claude-plugin').is_dir():
        return ROOT.parents[1]
    return ROOT


def check():
    files = [p for p in ROOT.rglob('*') if p.is_file()]
    scan_root = _scan_root()
    repo_files = [
        p for p in scan_root.rglob('*')
        if p.is_file() and '.git' not in p.parts
    ]
    bad = [
        str(p.relative_to(scan_root))
        for p in repo_files
        if 'node_modules' in p.parts
        or '__pycache__' in p.parts
        or p.suffix.lower() in FORBIDDEN_EXTS
        or p.name.lower() in FORBIDDEN_NAMES
    ]
    missing = []
    for p in ROOT.rglob('*.md'):
        for target in re.findall(r'\]\(([^)]+)\)', p.read_text(encoding='utf-8')):
            if '://' in target or target.startswith('#'):
                continue
            target = target.split('#', 1)[0]
            if target and not (p.parent / target).exists():
                missing.append({'file': str(p.relative_to(ROOT)), 'target': target})
    sensitive = []
    for p in repo_files:
        if p.resolve() == SELF_PATH or p.suffix.lower() not in TEXT_EXTS:
            continue
        text = p.read_text(encoding='utf-8', errors='replace')
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, rx in SENSITIVE_RULES:
                if rx.search(line):
                    sensitive.append({
                        'rule': rule_name,
                        'file': str(p.relative_to(scan_root)),
                        'line': lineno,
                    })
    size = sum(p.stat().st_size for p in files)
    return {
        'ok': not bad and not missing and not sensitive and size < 1024 * 1024,
        'files': len(files),
        'bytes': size,
        'forbidden_bundles': bad,
        'missing_links': missing,
        'sensitive_findings': sensitive,
        'size_budget_bytes': 1024 * 1024,
    }


if __name__ == '__main__':
    result = check()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(not result['ok'])
