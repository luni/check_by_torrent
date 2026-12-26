#!/usr/bin/env python3
"""Differential fuzzer: compare torsum against the Python reference.

Generates random torrent layouts with random mutations (corruption,
truncation, missing files, orphans, incomplete variants) and random flag
combinations, then runs both implementations in fresh temp dirs and
compares exit codes, resulting file trees and stdout.

Usage:
    python3 scripts/differential_fuzz.py [iterations] [seed]

Requires a checkout of the python-legacy branch with uv sync run in it;
point PYLEGACY at it (default: /tmp/pylegacy) and build the release
binary first (cargo build --release).

Known intentional divergences are normalized away:
- python re-marks already-renamed files in its final pass (fresh dedup
  set); torsum dedups deliberately
- orphan listings are sorted in torsum, filesystem-order in python
- scenarios combining incomplete variants with orphan scans are skipped
  (torsum protects the variants, python orphans them)
"""
import hashlib, os, random, subprocess, sys, tempfile

RUST = os.environ.get('TORSUM_BIN', os.path.join(os.path.dirname(__file__), '..', 'target', 'release', 'torsum'))
PYLEGACY = os.environ.get('PYLEGACY', '/tmp/pylegacy')
PY = ['uv', 'run', '--project', PYLEGACY, 'python', '-m', 'check_by_torrent']
def enc(x):
    if isinstance(x, int): return b'i%de' % x
    if isinstance(x, bytes): return str(len(x)).encode() + b':' + x
    if isinstance(x, list): return b'l' + b''.join(enc(i) for i in x) + b'e'
    if isinstance(x, dict): return b'd' + b''.join(enc(k) + enc(v) for k, v in sorted(x.items())) + b'e'
def sha1(d): return hashlib.sha1(d).digest()

def snapshot(d):
    out = []
    for root, dirs, fs in os.walk(d):
        dirs.sort()
        for f in sorted(fs):
            if f == 'test.torrent': continue
            p = os.path.join(root, f)
            out.append((os.path.relpath(p, d), os.path.getsize(p), hashlib.sha1(open(p,'rb').read()).hexdigest()[:10]))
    return sorted(out)

def normalize_output(text):
    import re
    seen = set()
    out = []
    for line in text.splitlines():
        if re.match(r'^(\[DRY RUN\] )?(Would rename|Renamed incomplete file to|Cannot rename missing file|File already marked incomplete|Failed to rename)', line.strip()):
            rest = line.split(':', 1)[1].strip() if ':' in line else ''
            src = rest.split(' -> ')[0].strip()
            if src in seen:
                continue
            seen.add(src)
        out.append(line)
    # orphan/variant list order is fs-dependent in python, sorted in rust:
    # sort contiguous blocks of list entries before comparing
    result = []
    block = []
    def flush():
        result.extend(sorted(block))
        block.clear()
    action_prefixes = ('  - ', 'Deleting orphaned file:', '[DRY RUN] Would delete orphaned file:')
    for line in out:
        if line.startswith(action_prefixes):
            block.append(line)
        else:
            flush()
            result.append(line)
    flush()
    return '\n'.join(result)

UNICODE_DIRS = ['sub', 'daten-üöä', '日本語', 'données-é', 'sub']
UNICODE_FILES = ['übung-ß', 'ファイル', 'café-é', 'f']


def component(rng, pool, i):
    if pool is UNICODE_FILES and rng.random() < 0.3:
        return f'{rng.choice(pool)}{i}.bin'
    if pool is UNICODE_DIRS and rng.random() < 0.3:
        return rng.choice(pool)
    return 'sub' if pool is UNICODE_DIRS else f'f{i}.bin'

def gen(rng):
    piece_len = rng.choice([512, 4096, 16384])
    single = rng.random() < 0.35
    if single:
        size = rng.choice([0, rng.randint(1, 300), rng.randint(piece_len, piece_len * 3)])
        content = bytes(size) if rng.random() < 0.3 else rng.randbytes(size)
        pieces = b''.join(sha1(content[o:o+piece_len]) for o in range(0, len(content), piece_len))
        tb = enc({b'info': {b'name': b'solo.bin', b'piece length': piece_len, b'pieces': pieces, b'length': len(content)}})
        files = [('solo.bin', content)]
        root_name = 'data'
    else:
        nfiles = rng.randint(2, 5)
        files = []
        for i in range(nfiles):
            size = rng.choice([0, rng.randint(1, 500), rng.randint(1, piece_len)])
            content = bytes(size) if rng.random() < 0.3 else rng.randbytes(size)
            # nested paths sometimes, unicode components sometimes
            fname = component(rng, UNICODE_FILES, i)
            if rng.random() < 0.4:
                depth = rng.randint(1, 3)
                dirs = [component(rng, UNICODE_DIRS, i) for _ in range(depth)]
                name = '/'.join(dirs + [fname])
            else:
                name = fname
            files.append((name, content))
        stream = b''.join(c for _, c in files)
        fentries = [{b'length': len(c), b'path': [p.encode() for p in n.split('/')]} for n, c in files]
        pieces = b''.join(sha1(stream[o:o+piece_len]) for o in range(0, len(stream), piece_len))
        root_name = 'daten-ö' if rng.random() < 0.25 else 'data'
        tb = enc({b'info': {b'name': root_name.encode(), b'piece length': piece_len, b'pieces': pieces, b'files': fentries}})

    mutations = []
    for name, content in files:
        r = rng.random()
        c = content
        if r < 0.2 and len(c) > 0:
            c = bytearray(c); c[rng.randrange(len(c))] ^= 0xff; c = bytes(c)
        elif r < 0.35:
            c = c[:len(c) // 2]
        elif r < 0.45:
            mutations.append((name, None)); continue
        elif r < 0.55:
            c = c + os.urandom(17)
        mutations.append((name, c))
    incomplete = None
    if rng.random() < 0.3 and files:
        n, c = rng.choice(files)
        incomplete = ('incomplete.' + os.path.basename(n), os.path.dirname(n), c)

    orphans = None
    if rng.random() < 0.5:
        orphans = [rng.randbytes(rng.randint(1, 30)) for _ in range(rng.randint(1, 2))]

    flags = []
    custom_prefix = None
    if rng.random() < 0.3:
        custom_prefix = rng.choice(['part.', '.partial-', 'dl_'])
    if rng.random() < 0.5: flags.append('--continue-on-error')
    if rng.random() < 0.4: flags.append('--overwrite-empty-pieces')
    if rng.random() < 0.35: flags.append('--mark-incomplete')
    if rng.random() < 0.25: flags.append('--restore-incomplete')
    if rng.random() < 0.2: flags.append('--dry-run')
    if custom_prefix: flags += ['--incomplete-prefix', custom_prefix]
    if rng.random() < 0.3: flags.append('--list-orphans' if rng.random() < 0.5 else '--delete-orphans')

    def setup(d):
        open(os.path.join(d, 'test.torrent'), 'wb').write(tb)
        for name, c in mutations:
            if c is None: continue
            rel = name if single else os.path.join(root_name, name)
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True) if os.path.dirname(rel) else None
            open(p, 'wb').write(c)
        if incomplete:
            base, parent, c = incomplete
            rel = os.path.join(root_name, parent, base) if (parent and not single) else (os.path.join(root_name, base) if not single else base)
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True) if os.path.dirname(rel) else None
            open(p, 'wb').write(c)
        # random orphan files inside the tree (deterministic content)
        if not single and orphans:
            for oi, oc in enumerate(orphans):
                open(os.path.join(d, root_name, f'orphan{oi}.bin'), 'wb').write(oc)
    return setup, flags

rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
mismatches = 0
runs = int(sys.argv[1]) if len(sys.argv) > 1 else 100
skipped = 0
for i in range(runs):
    setup, flags = gen(rng)
    # documented divergence: rust protects incomplete-prefixed payload variants
    # in orphan scans, python orphans them. Skip iterations combining both.
    probe = tempfile.mkdtemp()
    setup(probe)
    has_variant = any(f.startswith(('incomplete.', 'part.', '.partial-', 'dl_'))
                      for _, _, fs in os.walk(probe) for f in fs)
    if has_variant and any('orphans' in f for f in flags):
        skipped += 1
        continue
    results = []
    for impl, cmd in [('py', PY), ('rust', [RUST])]:
        d = tempfile.mkdtemp()
        setup(d)
        try:
            r = subprocess.run(cmd + ['test.torrent', '--no-progress'] + flags, capture_output=True, cwd=d, timeout=30)
            results.append((r.returncode, snapshot(d), normalize_output(r.stdout.decode())))
        except subprocess.TimeoutExpired:
            results.append(('TIMEOUT', [], ''))
    a, b = results
    if a[0] != b[0] or a[1] != b[1] or a[2] != b[2]:
        mismatches += 1
        print(f'iter {i}: DIFF rc={a[0]}/{b[0]} flags={flags}')
        if a[1] != b[1]:
            print(f'  py tree:   {a[1][:6]}')
            print(f'  rust tree: {b[1][:6]}')
        if a[2] != b[2]:
            la, lb = a[2].splitlines(), b[2].splitlines()
            for x in range(max(len(la), len(lb))):
                va = la[x] if x < len(la) else '<EOF>'
                vb = lb[x] if x < len(lb) else '<EOF>'
                if va != vb:
                    print(f'  out py:   {va[:110]}\n  out rust: {vb[:110]}')
                    break
        if mismatches >= 3:
            print('stopping early'); sys.exit(1)
print(f'{runs} iterations, {mismatches} mismatches, {skipped} skipped (documented divergence)')
