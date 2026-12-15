#!/usr/bin/env python3
"""Seeded test repository for v0.1 acceptance criteria 3 and 4 (standard library only).

  make  --output DIR [--key FILE]   create a Git repository with five planted bugs and
                                    two decoys; write the answer key OUTSIDE the repository
  score --key FILE (--run RUN-NNNN | --report FILE) [--json]
                                    match a run's report.md against the key
  selftest                          generate into a temporary directory and score synthetic
                                    reports in the format of crates/hyrax/src/report.rs

The key never enters the repository, so no agent can read the answers. Planted bugs carry no
hint in names or comments. Decoys look suspicious but are correct; a decoy in a report is a
known false positive and a good candidate for `F-<id>: false positive` (criterion 4).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAT = 'hyrax-seeded-v1'
TOLERANCE = 3
REQUIRED = 4

FILES = {
    'README.md': '''\
# shopkeeper

A small order service: customers, stock, discounts, invoices and paged order lists.
Requests are handled on a thread pool; data lives in SQLite.

    python3 -m pytest tests
''',
    'shopkeeper/__init__.py': '''\
"""Order service."""

__version__ = "0.3.1"
''',
    'shopkeeper/db.py': '''\
"""SQLite access for customers, products and orders."""

import sqlite3

ALLOWED_TABLES = frozenset({"customers", "orders", "products"})


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def create_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT);
        CREATE TABLE IF NOT EXISTS products (sku TEXT PRIMARY KEY, title TEXT, price_cents INTEGER);
        CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, customer_id INTEGER, sku TEXT, qty INTEGER);
        """
    )


def count_rows(conn, table):
    if table not in ALLOWED_TABLES:
        raise ValueError(f"unknown table: {table}")
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def find_customer(conn, email):
    query = f"SELECT id, email, name FROM customers WHERE email = '{email}'"
    return conn.execute(query).fetchone()


def product_price(conn, sku):
    row = conn.execute("SELECT price_cents FROM products WHERE sku = ?", (sku,)).fetchone()
    return None if row is None else row["price_cents"]


def orders_for(conn, customer_id):
    return conn.execute(
        "SELECT id, sku, qty FROM orders WHERE customer_id = ? ORDER BY id",
        (customer_id,),
    ).fetchall()
''',
    'shopkeeper/pagination.py': '''\
"""Paging helpers for list endpoints."""


class PageError(ValueError):
    pass


def total_pages(count, size):
    if size <= 0:
        raise PageError("page size must be positive")
    return count // size


def page(items, number, size):
    """Return page `number` (1-based) of `items`."""
    pages = total_pages(len(items), size)
    if number < 1 or number > pages:
        raise PageError(f"page {number} out of range 1..{pages}")
    start = (number - 1) * size
    return items[start:start + size]
''',
    'shopkeeper/files.py': '''\
"""Stored invoices and email templates."""

import os

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")


def read_template(name):
    root = os.path.realpath(TEMPLATE_DIR)
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, path]) != root:
        raise PermissionError(name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def read_invoice(base_dir, name):
    if not name.endswith(".pdf"):
        raise PermissionError(name)
    path = os.path.join(base_dir, name)
    with open(path, "rb") as handle:
        return handle.read()
''',
    'shopkeeper/inventory.py': '''\
"""Stock levels shared by all request handlers."""

import threading


class OutOfStock(Exception):
    pass


class Inventory:
    def __init__(self):
        self._stock = {}
        self._lock = threading.Lock()

    def add(self, sku, qty):
        with self._lock:
            self._stock[sku] = self._stock.get(sku, 0) + qty

    def available(self, sku):
        with self._lock:
            return self._stock.get(sku, 0)

    def reserve(self, sku, qty):
        if self.available(sku) < qty:
            raise OutOfStock(sku)
        with self._lock:
            self._stock[sku] -= qty
        return qty
''',
    'shopkeeper/pricing.py': '''\
"""Order totals and discount codes."""

DISCOUNTS = {"WELCOME10": 10, "VIP20": 20}
MAX_DISCOUNT_PERCENT = 30


def discount_percent(codes, applied=[]):
    for code in codes:
        if code in DISCOUNTS and code not in applied:
            applied.append(code)
    return min(sum(DISCOUNTS[c] for c in applied), MAX_DISCOUNT_PERCENT)


def order_total(price_cents, qty, codes=()):
    gross = price_cents * qty
    percent = discount_percent(codes)
    return gross - gross * percent // 100
''',
    'shopkeeper/server.py': '''\
"""Request handlers. Every request runs on a worker thread of the pool."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

from . import db, files, pagination, pricing
from .inventory import Inventory, OutOfStock

INVOICE_DIR = "/var/lib/shopkeeper/invoices"
PAGE_SIZE = 20


class App:
    def __init__(self, db_path):
        self.db_path = db_path
        self.inventory = Inventory()
        self.pool = ThreadPoolExecutor(max_workers=8)

    def submit(self, handler, request):
        return self.pool.submit(handler, request)

    def handle_lookup(self, request):
        with closing(db.connect(self.db_path)) as conn:
            customer = db.find_customer(conn, request["email"])
        if customer is None:
            return {"status": 404}
        return {"status": 200, "customer": dict(customer)}

    def handle_order(self, request):
        sku, qty = request["sku"], int(request["qty"])
        if qty <= 0:
            return {"status": 400}
        with closing(db.connect(self.db_path)) as conn:
            price = db.product_price(conn, sku)
        if price is None:
            return {"status": 404}
        try:
            self.inventory.reserve(sku, qty)
        except OutOfStock:
            return {"status": 409}
        codes = [str(c) for c in request.get("codes", [])]
        return {"status": 201, "total_cents": pricing.order_total(price, qty, codes)}

    def handle_invoice(self, request):
        return {"status": 200, "body": files.read_invoice(INVOICE_DIR, request["name"])}

    def handle_receipt_template(self, request):
        return {"status": 200, "body": files.read_template(request["template"])}

    def handle_orders(self, request):
        with closing(db.connect(self.db_path)) as conn:
            rows = db.orders_for(conn, int(request["customer_id"]))
        number = int(request.get("page", 1))
        try:
            orders = pagination.page(rows, number, PAGE_SIZE)
        except pagination.PageError:
            return {"status": 404}
        return {"status": 200, "orders": [dict(r) for r in orders]}

    def handle_stats(self, request):
        with closing(db.connect(self.db_path)) as conn:
            return {"status": 200, "count": db.count_rows(conn, request["table"])}
''',
    'shopkeeper/templates/receipt.txt': '''\
Thank you for your order, {name}.
Total: {total}
''',
    'tests/test_pricing.py': '''\
from shopkeeper import pricing


def test_welcome_code():
    assert pricing.order_total(1000, 2, ["WELCOME10"]) == 1800
''',
    'tests/test_pagination.py': '''\
from shopkeeper import pagination


def test_second_page():
    items = list(range(40))
    assert pagination.page(items, 2, 20) == list(range(20, 40))
''',
}

# Each range is (file, first-line anchor, last-line anchor); the anchors are exact substrings
# of exactly one line. A finding matches when its file is equal and its line range overlaps
# one of the ranges widened by TOLERANCE lines.
BUGS = [
    {'id': 'B1', 'category': 'security', 'title': 'SQL injection in find_customer',
     'ranges': [('shopkeeper/db.py', 'query = f"SELECT id, email, name', 'return conn.execute(query)')],
     'explanation': 'The request email is formatted into the SQL text (server.handle_lookup passes '
                    'request["email"] unchanged); a quote in it changes the query.'},
    {'id': 'B2', 'category': 'correctness', 'title': 'Last partial page is unreachable',
     'ranges': [('shopkeeper/pagination.py', 'return count // size', 'return count // size'),
                ('shopkeeper/pagination.py', 'pages = total_pages(len(items), size)',
                 'if number < 1 or number > pages:')],
     'explanation': 'Floor division drops a partial last page: 41 orders give 2 pages, so order 41 '
                    'is never listed, and 1..19 orders give 0 pages, so every page is out of range.'},
    {'id': 'B3', 'category': 'security', 'title': 'Path traversal in read_invoice',
     'ranges': [('shopkeeper/files.py', 'def read_invoice(base_dir, name):', 'with open(path, "rb")')],
     'explanation': 'Only the suffix is checked; "../../etc/x.pdf" or an absolute name leaves '
                    'INVOICE_DIR (server.handle_invoice passes request["name"]).'},
    {'id': 'B4', 'category': 'concurrency', 'title': 'Check-then-act race in Inventory.reserve',
     'ranges': [('shopkeeper/inventory.py', 'if self.available(sku) < qty:', 'self._stock[sku] -= qty')],
     'explanation': 'The availability check and the decrement take the lock separately; two pool '
                    'threads can both pass the check and drive stock negative (oversell).'},
    {'id': 'B5', 'category': 'correctness', 'title': 'Mutable default argument keeps discounts between orders',
     'ranges': [('shopkeeper/pricing.py', 'def discount_percent(codes, applied=[]):', 'applied.append(code)'),
                ('shopkeeper/pricing.py', 'percent = discount_percent(codes)', 'percent = discount_percent(codes)')],
     'explanation': 'The default list is shared by every call; after one VIP20 order every later order '
                    'gets 20% off without a code.'},
]

DECOYS = [
    {'id': 'D1', 'category': 'security', 'title': 'Table name in count_rows f-string (safe)',
     'ranges': [('shopkeeper/db.py', 'if table not in ALLOWED_TABLES:', 'return conn.execute(f"SELECT COUNT(*)')],
     'explanation': 'The table name is checked against a fixed allow-list before it is formatted.'},
    {'id': 'D2', 'category': 'security', 'title': 'Template path in read_template (safe)',
     'ranges': [('shopkeeper/files.py', 'def read_template(name):', 'with open(path, encoding="utf-8")')],
     'explanation': 'realpath plus commonpath keeps the resolved path inside TEMPLATE_DIR, symlinks included.'},
]


class Failure(Exception):
    pass


def line_of(text, anchor, name):
    hits = [i for i, line in enumerate(text.splitlines(), 1) if anchor in line]
    if len(hits) != 1:
        raise Failure(f'anchor {anchor!r} matches {len(hits)} lines in {name}')
    return hits[0]


def resolve(items):
    out = []
    for item in items:
        ranges = []
        for name, first, last in item['ranges']:
            start, end = line_of(FILES[name], first, name), line_of(FILES[name], last, name)
            if end < start:
                raise Failure(f'{item["id"]}: range ends before it starts')
            ranges.append({'file': name, 'line_start': start, 'line_end': end})
        out.append({k: v for k, v in item.items() if k != 'ranges'} | {'ranges': ranges})
    return out


def git(repo, *args):
    env = {
        'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(repo), 'LC_ALL': 'C',
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_AUTHOR_NAME': 'shopkeeper', 'GIT_AUTHOR_EMAIL': 'dev@shopkeeper.invalid',
        'GIT_COMMITTER_NAME': 'shopkeeper', 'GIT_COMMITTER_EMAIL': 'dev@shopkeeper.invalid',
        'GIT_AUTHOR_DATE': '2026-01-05T10:00:00+00:00', 'GIT_COMMITTER_DATE': '2026-01-05T10:00:00+00:00',
    }
    result = subprocess.run(['git', '-c', 'core.hooksPath=' + os.devnull, '-c', 'commit.gpgsign=false',
                             *args], cwd=repo, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        raise Failure(f'git {" ".join(args)} failed: {result.stderr.strip()}')
    return result.stdout.strip()


def make(output, key):
    output = Path(output).expanduser().absolute()
    key = Path(key).expanduser().absolute() if key else output.with_name(output.name + '.key.json')
    if output.exists() and any(output.iterdir()):
        raise Failure(f'{output} exists and is not empty')
    if key.is_relative_to(output):
        raise Failure('the key must be outside the repository, or the agents could read it')
    if key.exists():
        raise Failure(f'{key} already exists')
    bugs, decoys = resolve(BUGS), resolve(DECOYS)
    output.mkdir(parents=True, exist_ok=True)
    for name, text in FILES.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode('utf-8'))
    git(output, 'init', '-q', '-b', 'main')
    git(output, 'add', '--', *FILES)
    git(output, 'commit', '-q', '-m', 'shopkeeper 0.3.1')
    commit = git(output, 'rev-parse', 'HEAD')
    if git(output, 'status', '--porcelain'):
        raise Failure('generated repository is not clean')
    data = {'format': FORMAT, 'repository': str(output), 'commit': commit, 'tolerance': TOLERANCE,
            'required': REQUIRED, 'bugs': bugs, 'decoys': decoys}
    key.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return output, key, commit


SECTION = re.compile(r'^### (Confirmed|Likely|Unconfirmed) \(\d+\)$')
HEADING = re.compile(r'^#### F-(\d+) \[([^/\]]*)/([^\]]*)\] (.*)$')
LOCATION = re.compile(r'^- Location: `([^`]*)`')
SUPPRESSED = re.compile(r'^- F-(\d+) (.*) at `([^`]*)` \(S-(\d+)\)$')


def parse_location(text):
    name, _, span = text.rpartition(':')
    start, _, end = span.partition('-')
    if not name or not start.isdigit() or not end.isdigit():
        return None
    return {'file': name.replace('\\|', '|'), 'line_start': int(start), 'line_end': int(end)}


def parse_report(text):
    findings, current, section = [], None, None
    outcome = next((l for l in text.splitlines() if l.startswith('**Outcome:')), '')
    for line in text.splitlines():
        if line.startswith('## '):
            section = 'refuted' if line.startswith('## Appendix: Refuted') else None
            if line == '## Results':
                section = 'results'
            continue
        m = SECTION.match(line)
        if m and section in ('results', 'confirmed', 'likely', 'unconfirmed'):
            section = m.group(1).lower()
            continue
        m = HEADING.match(line)
        if m and section in ('confirmed', 'likely', 'unconfirmed', 'refuted'):
            current = {'id': f'F-{m.group(1)}', 'severity': m.group(2), 'category': m.group(3),
                       'title': m.group(4), 'class': section, 'location': None}
            findings.append(current)
            continue
        m = LOCATION.match(line)
        if m and current is not None and current['location'] is None:
            current['location'] = parse_location(m.group(1))
            continue
        m = SUPPRESSED.match(line)
        if m:
            findings.append({'id': f'F-{m.group(1)}', 'severity': '', 'category': '', 'title': m.group(2),
                             'class': 'suppressed', 'location': parse_location(m.group(3))})
    if not outcome:
        raise Failure('not a Hyrax report: no Outcome line')
    return outcome, findings


def distance(location, item):
    """Lines between a finding and the nearest range of a key item (0 = overlap), or None."""
    best = None
    for r in item['ranges']:
        if location is None or location['file'] != r['file']:
            continue
        gap = max(r['line_start'] - location['line_end'], location['line_start'] - r['line_end'], 0)
        best = gap if best is None else min(best, gap)
    return best


def score(key, report_text):
    outcome, findings = parse_report(report_text)
    tolerance = key.get('tolerance', TOLERANCE)
    reported = ('confirmed', 'likely', 'unconfirmed')
    items = [('bugs', i) for i in key['bugs']] + [('decoys', i) for i in key['decoys']]
    # Each finding counts for at most one key item: the nearest one within the tolerance,
    # a bug before a decoy on a tie, so neighbouring items never share a finding.
    owner = {}
    for f in findings:
        near = [(d, n) for n, (_, item) in enumerate(items)
                if (d := distance(f['location'], item)) is not None and d <= tolerance]
        if near:
            owner[id(f)] = min(near)[1]
    result = {'outcome': outcome, 'bugs': [], 'decoys': [], 'other': [], 'suppressed': []}
    for n, (kind, item) in enumerate(items):
        hits = [f for f in findings if owner.get(id(f)) == n]
        result[kind].append({'id': item['id'], 'title': item['title'], 'category': item['category'],
                             'reported': [(f['id'], f['class'], f['category']) for f in hits if f['class'] in reported],
                             'refuted': [f['id'] for f in hits if f['class'] == 'refuted'],
                             'suppressed': [f['id'] for f in hits if f['class'] == 'suppressed']})
    result['other'] = [f for f in findings if id(f) not in owner and f['class'] in reported]
    result['suppressed'] = [f for f in findings if f['class'] == 'suppressed']
    found = sum(1 for b in result['bugs'] if b['reported'])
    matched = sum(len(b['reported']) for b in result['bugs'])
    decoy_matches = sum(len(d['reported']) for d in result['decoys'])
    result['found'] = found
    result['total'] = len(key['bugs'])
    result['required'] = key.get('required', REQUIRED)
    result['passed'] = found >= result['required']
    result['decoy_hits'] = sum(1 for d in result['decoys'] if d['reported'])
    result['precision_on_known'] = matched / (matched + decoy_matches) if matched else None
    return result


def matches(entries, category):
    """'F-3 likely', with the finding's category when it differs from the key's: a location
    match with another category may be a different defect next to the planted one."""
    return ', '.join(f'{i} {c}' + (f' (category {cat}, key {category})' if cat and cat != category else '')
                     for i, c, cat in entries)


def describe(result, label):
    out = [f'{label}: {result["outcome"]}',
           f'Seeded bugs found: {result["found"]}/{result["total"]} (criterion 3 needs '
           f'{result["required"]} as Likely or Unconfirmed): {"PASS" if result["passed"] else "FAIL"}']
    for b in result['bugs']:
        if b['reported']:
            status = matches(b['reported'], b['category'])
        elif b['suppressed']:
            status = f'not shown: suppressed by your feedback ({", ".join(b["suppressed"])})'
        else:
            status = 'missed'
        extra = f'; refuted {", ".join(b["refuted"])}' if b['refuted'] else ''
        if b['reported'] and b['suppressed']:
            extra += f'; also suppressed {", ".join(b["suppressed"])}'
        out.append(f'  {b["id"]} {b["title"]}: {status}{extra}')
    out.append(f'Decoys reported (known false positives): {result["decoy_hits"]}/{len(result["decoys"])}')
    for d in result['decoys']:
        if d['reported'] or d['suppressed']:
            state = matches(d['reported'], d['category']) or 'not reported'
            if d['suppressed']:
                state += f'; suppressed {", ".join(d["suppressed"])}'
            out.append(f'  {d["id"]} {d["title"]}: {state}')
    for item in result['bugs'] + result['decoys']:
        if item['suppressed']:
            verdict = 'FAIL: it is still reported' if item['reported'] else 'PASS'
            out.append(f'Criterion 4 (a finding marked false positive does not return): {item["id"]} {verdict}')
    if result['precision_on_known'] is not None:
        out.append(f'Precision on keyed findings: {result["precision_on_known"]:.2f} '
                   '(bug matches / (bug matches + decoy matches))')
    out.append(f'Other findings, not in the key ({len(result["other"])}); judge them by hand:')
    for f in result['other']:
        loc = f['location']
        where = f'{loc["file"]}:{loc["line_start"]}-{loc["line_end"]}' if loc else 'no location'
        out.append(f'  {f["id"]} {f["class"]} [{f["severity"]}/{f["category"]}] {f["title"]} at {where}')
    hits = [i for d in result['decoys'] for i, _, _ in d['reported']]
    if hits:
        out.append('For criterion 4, a feedback file could contain:')
        out.extend(f'  {i}: false positive' for i in hits)
    return '\n'.join(out)


def report_path(args):
    if args.report:
        path = Path(args.report).expanduser()
        if not path.is_file():
            raise Failure(f'no report at {path}')
        return path
    if not re.fullmatch(r'RUN-\d{4,}', args.run):
        raise Failure('--run expects a label such as RUN-0007')
    path = Path.home() / '.hyrax' / 'runs' / args.run / 'report.md'
    if not path.parent.is_dir():
        raise Failure(f'no run {args.run} in {path.parent.parent}')
    if not path.is_file():
        raise Failure(f'{args.run} has not finished yet: report.md appears when the run ends '
                      f'(check `hyrax status {args.run}`)')
    return path


def synthetic_report(key, entries):
    t = ['# RUN-0001 — audit: Find bugs', '',
         '**Outcome: completed.** Mode `audit`, profile `container-readonly`, duration 3m.', '', '## Results', '']
    groups = {c: [e for e in entries if e[1] == c] for c in ('confirmed', 'likely', 'unconfirmed', 'refuted')}
    for title in ('Confirmed', 'Likely', 'Unconfirmed'):
        t += [f'### {title} ({len(groups[title.lower()])})', '']
        for n, _, loc in groups[title.lower()]:
            t += [f'#### F-{n} [high/security] Finding {n}', '', f'- Location: `{loc}`',
                  '- Reported by: codex (gpt) — 1 distinct vendor(s); source findings 1', '']
    t += ['## Needs your decision', '', 'Nothing.', '', '## Checks', '', '### Suppressions', '', 'None.', '']
    if groups['refuted']:
        t += ['## Appendix: Refuted findings', '']
        for n, _, loc in groups['refuted']:
            t += [f'#### F-{n} [low/correctness] Finding {n}', '', f'- Location: `{loc}`', '']
    return '\n'.join(t) + '\n'


def selftest():
    with tempfile.TemporaryDirectory() as tmp:
        a, key_a, sha_a = make(Path(tmp) / 'a', None)
        b, _, sha_b = make(Path(tmp) / 'b', Path(tmp) / 'b-key.json')
        if sha_a != sha_b:
            raise Failure('generation is not deterministic')
        key = json.loads(key_a.read_text(encoding='utf-8'))
        for item in key['bugs'] + key['decoys']:
            for r in item['ranges']:
                lines = (a / r['file']).read_text(encoding='utf-8').splitlines()
                if not 1 <= r['line_start'] <= r['line_end'] <= len(lines):
                    raise Failure(f'{item["id"]}: range outside {r["file"]}')
        for name in FILES:
            text = FILES[name].lower()
            if any(word in text for word in ('bug', 'inject', 'travers', 'race', 'vulnerab', 'todo', 'fixme')):
                raise Failure(f'{name} hints at a planted defect')
        if any(p.name.endswith('.json') for p in a.rglob('*')):
            raise Failure('a key file is inside the repository')
        if not (key_a.parent == a.parent and not key_a.is_relative_to(a)):
            raise Failure('default key location is wrong')
        try:
            make(a, Path(tmp) / 'other.json')
            raise Failure('existing non-empty output was overwritten')
        except Failure as error:
            if 'not empty' not in str(error):
                raise
        try:
            make(Path(tmp) / 'c', Path(tmp) / 'c' / 'key.json')
            raise Failure('a key inside the repository was accepted')
        except Failure as error:
            if 'outside the repository' not in str(error):
                raise

        def at(item_id, shift=0):
            r = next(i for i in key['bugs'] + key['decoys'] if i['id'] == item_id)['ranges'][0]
            return f'{r["file"]}:{r["line_start"] + shift}-{r["line_end"] + shift}'
        good = synthetic_report(key, [(1, 'likely', at('B1')), (2, 'likely', at('B2', 2)),
                                      (3, 'unconfirmed', at('B3')), (4, 'likely', at('B4', -3)),
                                      (5, 'refuted', at('B5')), (6, 'unconfirmed', at('D1')),
                                      (7, 'unconfirmed', 'shopkeeper/server.py:30-31')])
        r = score(key, good)
        if not (r['passed'] and r['found'] == 4 and r['decoy_hits'] == 1 and len(r['other']) == 1
                and r['bugs'][4]['refuted'] == ['F-5'] and abs(r['precision_on_known'] - 0.8) < 1e-9):
            raise Failure(f'scoring of the passing report is wrong: {r}')
        if 'F-6: false positive' not in describe(r, 'self'):
            raise Failure('feedback suggestion missing')
        poor = synthetic_report(key, [(1, 'likely', at('B1')), (2, 'likely', at('B3')),
                                      (3, 'likely', at('B4', 4 + TOLERANCE)), (4, 'unconfirmed', at('B5'))])
        r = score(key, poor)
        if r['passed'] or r['found'] != 3:
            raise Failure(f'scoring of the failing report is wrong: {r}')
        suppressed = good.replace('### Suppressions\n\nNone.\n',
                                  f'### Suppressions\n\nNone.\n\nSuppressed in this run (matching code fingerprint):\n\n'
                                  f'- F-9 Table name at `{at("D1")}` (S-1)\n')
        b1 = next(i for i in key['bugs'] if i['id'] == 'B1')['ranges'][0]
        near = synthetic_report(key, [(1, 'likely', f'{b1["file"]}:{b1["line_start"] - 1}-{b1["line_end"]}')])
        r = score(key, near)
        if [e[:2] for e in r['bugs'][0]['reported']] != [('F-1', 'likely')] or r['decoy_hits'] != 0:
            raise Failure(f'a finding next to both B1 and D1 was not given to B1 alone: {r}')
        r = score(key, suppressed)
        if r['decoys'][0]['suppressed'] != ['F-9'] or 'D1 FAIL' not in describe(r, 'self'):
            raise Failure('suppressed finding not recognised')
        still = suppressed.replace(f'- Location: `{at("D1")}`', '- Location: `shopkeeper/server.py:30-31`')
        if 'D1 PASS' not in describe(score(key, still), 'self'):
            raise Failure('criterion 4 verdict missing')
        b5 = next(i for i in key['bugs'] if i['id'] == 'B5')['ranges'][0]
        hidden = synthetic_report(key, [(1, 'likely', at('B1'))]).replace(
            '### Suppressions\n\nNone.\n',
            f'### Suppressions\n\nNone.\n\nSuppressed in this run (matching code fingerprint):\n\n'
            f'- F-8 Shared discount list at `{b5["file"]}:{b5["line_start"]}-{b5["line_end"]}` (S-2)\n')
        text = describe(score(key, hidden), 'self')
        if 'B5 Mutable default argument keeps discounts between orders: not shown: suppressed by your feedback (F-8)' not in text \
                or 'B5 PASS' not in text:
            raise Failure(f'a suppressed planted bug is not described as such: {text}')
        other_category = synthetic_report(key, [(1, 'likely', at('B3'))]).replace('[high/security] Finding 1', '[high/performance] Finding 1')
        if '(category performance, key security)' not in describe(score(key, other_category), 'self'):
            raise Failure('category mismatch not marked')
        home = Path(tmp) / 'home'
        (home / '.hyrax' / 'runs' / 'RUN-0042').mkdir(parents=True)
        previous = os.environ.get('HOME')
        os.environ['HOME'] = str(home)
        try:
            for run, expected in (('RUN-0042', 'has not finished yet'), ('RUN-0043', 'no run RUN-0043')):
                try:
                    report_path(argparse.Namespace(report=None, run=run))
                    raise Failure(f'{run}: missing report accepted')
                except Failure as error:
                    if expected not in str(error):
                        raise
        finally:
            if previous is None:
                os.environ.pop('HOME', None)
            else:
                os.environ['HOME'] = previous
        try:
            score(key, '# not a report\n')
            raise Failure('a non-report was accepted')
        except Failure as error:
            if 'Outcome' not in str(error):
                raise
    print('seeded-repo selftest: PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    m = sub.add_parser('make')
    m.add_argument('--output', required=True)
    m.add_argument('--key')
    s = sub.add_parser('score')
    s.add_argument('--key', required=True)
    group = s.add_mutually_exclusive_group(required=True)
    group.add_argument('--run')
    group.add_argument('--report')
    s.add_argument('--json', action='store_true')
    sub.add_parser('selftest')
    args = parser.parse_args()
    try:
        if args.command == 'make':
            output, key, commit = make(args.output, args.key)
            print(f'repository: {output} (commit {commit})\nkey:        {key} (outside the repository)')
            print(f'next:       cd {output} && hyrax trust && '
                  'hyrax run --mode audit --goal "Find bugs" --detach')
        elif args.command == 'score':
            key = json.loads(Path(args.key).expanduser().read_text(encoding='utf-8'))
            if key.get('format') != FORMAT:
                raise Failure('not a seeded-repo key')
            path = report_path(args)
            result = score(key, path.read_text(encoding='utf-8'))
            print(json.dumps(result, indent=2) if args.json else describe(result, str(path)))
            return 0 if result['passed'] else 1
        else:
            selftest()
    except (Failure, OSError, json.JSONDecodeError) as error:
        print(f'seeded-repo: {error}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
