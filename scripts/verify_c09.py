#!/usr/bin/env python3
"""C09 acceptance verifier — INDEPENDENT of the generator.

Checks (docs/plan.md §14, C09 row):
  1. exactly 10 dataset dirs under fixtures/datasets/
  2. each dir has exercises.md (>=4 questions) + answer-key.json;
     answer ids match exercise ids; no orphan answers
  3. fictional-only scan: no real-world TLDs, no non-RFC5737/loopback IPs,
     no base64/secret-looking blobs, emails only on reserved TLDs
  4. keys consistent with data: every machine-checkable fact in
     answer-key.json is recomputed here from the files on disk, plus the
     Q1 answer (total record/line count) is cross-checked.

Exit code 0 iff all checks pass.
"""
import csv
import datetime
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.abspath(os.path.join(HERE, '..', 'fixtures', 'datasets'))
FAILURES = []
NPASS = 0


def check(ok, msg):
    global NPASS
    if ok:
        NPASS += 1
        print('PASS %s' % msg)
    else:
        FAILURES.append(msg)
        print('FAIL %s' % msg)


def read_lines(path):
    with open(path, 'rb') as f:
        data = f.read()
    return data.decode('utf-8-sig').splitlines(), data


def top_by_count(counter):
    """(key, count); ties broken alphabetically — same rule as generator."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[0]


# ---------------------------------------------------------------- structure
dirs = sorted(d for d in os.listdir(BASE)
              if os.path.isdir(os.path.join(BASE, d)) and re.match(r'^\d{2}-', d))
check(len(dirs) == 10, 'exactly 10 dataset dirs (found %d: %s)' % (len(dirs), dirs))

for d in dirs:
    dp = os.path.join(BASE, d)
    exp, keyp = os.path.join(dp, 'exercises.md'), os.path.join(dp, 'answer-key.json')
    check(os.path.isfile(exp), '%s: exercises.md exists' % d)
    check(os.path.isfile(keyp), '%s: answer-key.json exists' % d)
    if not (os.path.isfile(exp) and os.path.isfile(keyp)):
        continue
    text = open(exp, encoding='utf-8').read()
    qids = re.findall(r'^### (Q\d+)\b', text, re.M)
    check(len(qids) >= 4, '%s: >=4 exercises (found %d)' % (d, len(qids)))
    try:
        kd = json.load(open(keyp, encoding='utf-8'))
        answers = kd.get('answers', {})
        missing = [q for q in qids if q not in answers]
        extra = [q for q in answers if q not in qids]
        check(not missing, '%s: answers cover all exercise ids (missing %s)' % (d, missing))
        check(not extra, '%s: no orphan answers (extra %s)' % (d, extra))
        check(bool(kd.get('facts')), '%s: answer-key has facts block' % d)
    except Exception as e:
        check(False, '%s: answer-key.json parses (%s)' % (d, e))

# ------------------------------------------------- fictional-only scan
BANNED_TLD = re.compile(
    r'\.(?:com|net|org|edu|gov|mil|int|info|biz|me|tv|cc|io|co|uk|de|fr|ru|cn|'
    r'jp|br|in|au|ca|nl|se|no|fi|dk|pl|es|it|ch|at|be|ie|pt|gr|cz|hu|ro|bg|rs|'
    r'ua|by|kz|tr|il|ae|sa|eg|za|ng|ke|mx|ar|cl|pe|ve|ec|uy|bo|gt|cu|do|ht|'
    r'jm|tt|bs|bb|hn|ni|cr|pa|sv)(?![A-Za-z0-9])', re.I)
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
ALLOWED_IP_PREFIX = ('192.0.2.', '198.51.100.', '203.0.113.')
ALLOWED_IP_EXACT = ('127.0.0.1', '0.0.0.0')
ENTROPY_RE = re.compile(r'[A-Za-z0-9+/]{28,}={0,2}')
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+')
RESERVED_DOMAIN = re.compile(r'\.(invalid|example|test)$', re.I)

scan_files = []
for root, _dn, fnames in os.walk(BASE):
    for fn in sorted(fnames):
        scan_files.append(os.path.join(root, fn))
tld_hits, ip_hits, ent_hits, mail_hits = [], [], [], []
for fp in scan_files:
    with open(fp, 'rb') as f:
        txt = f.read().decode('utf-8-sig', errors='replace')
    rel = os.path.relpath(fp, BASE)
    tld_hits += [(rel, m.group(0)) for m in BANNED_TLD.finditer(txt)]
    ent_hits += [(rel, m.group(0)[:40]) for m in ENTROPY_RE.finditer(txt)]
    for m in IP_RE.finditer(txt):
        ip = m.group(0)
        if not (ip.startswith(ALLOWED_IP_PREFIX) or ip in ALLOWED_IP_EXACT):
            ip_hits.append((rel, ip))
    for m in EMAIL_RE.finditer(txt):
        if not RESERVED_DOMAIN.search(m.group(0)):
            mail_hits.append((rel, m.group(0)))
check(not tld_hits, 'fictional scan: no real-world TLDs (%s)' % tld_hits[:5])
check(not ip_hits, 'fictional scan: all IPs in RFC5737/loopback ranges (%s)' % ip_hits[:5])
check(not ent_hits, 'fictional scan: no base64/secret-looking blobs (%s)' % ent_hits[:3])
check(not mail_hits, 'fictional scan: no non-reserved emails (%s)' % mail_hits[:5])

# ------------------------------------------- keys consistent with data
def recompute(d):
    p = os.path.join(BASE, d)
    name = d
    if name.startswith('01-'):
        lines, _ = read_lines(os.path.join(p, 'vpn-login.csv'))
        rows = list(csv.reader(io.StringIO('\n'.join(lines))))
        data = rows[1:]
        fails = {}
        for r in data:
            if r[5] == 'failure':
                fails[r[1]] = fails.get(r[1], 0) + 1
        tu, tn = top_by_count(fails)
        return {'row_count': len(data), 'failure_count': sum(fails.values()),
                'unique_users': len({r[1] for r in data}),
                'first_ts': min(r[0] for r in data), 'last_ts': max(r[0] for r in data),
                'top_fail_user': tu, 'top_fail_user_count': tn}
    if name.startswith('02-'):
        lines, _ = read_lines(os.path.join(p, 'auth-events.jsonl'))
        recs = [json.loads(l) for l in lines if l.strip()]
        ev = {}
        for r in recs:
            ev[r['event']] = ev.get(r['event'], 0) + 1
        return {'record_count': len(recs), 'by_event': dict(sorted(ev.items())),
                'unique_users': len({r['user'] for r in recs}),
                'failed_password_count': ev['failed_password'],
                'first_ts': min(r['ts'] for r in recs),
                'last_ts': max(r['ts'] for r in recs)}
    if name.startswith('03-'):
        doc = json.load(open(os.path.join(p, 'endpoint-events.json'), encoding='utf-8'))
        evs = doc['events']
        sev = {}
        for e in evs:
            sev[str(e['severity'])] = sev.get(str(e['severity']), 0) + 1
        return {'event_count': len(evs), 'severity_counts': dict(sorted(sev.items())),
                'unique_hosts': len({e['host'] for e in evs}),
                'categories': sorted({e['category'] for e in evs}),
                'first_ts': min(e['ts'] for e in evs)}
    if name.startswith('04-'):
        tree = ET.parse(os.path.join(p, 'siem-export.xml'))
        evs = tree.getroot().findall('event')
        oc, pc, srcs = {}, {}, set()
        for e in evs:
            oc[e.get('outcome')] = oc.get(e.get('outcome'), 0) + 1
            pc[e.get('protocol')] = pc.get(e.get('protocol'), 0) + 1
            srcs.add(e.get('src_ip'))
        return {'event_count': len(evs), 'outcome_counts': dict(sorted(oc.items())),
                'unique_src_ips': len(srcs), 'top_protocol': top_by_count(pc)[0],
                'first_ts': min(e.get('ts') for e in evs)}
    if name.startswith('05-'):
        lines, _ = read_lines(os.path.join(p, 'syslog.log'))
        sev, hosts, apps = {}, set(), set()
        failed = 0
        for l in lines:
            parts = l.split(' ')
            pri = int(parts[0].split('>')[0].lstrip('<'))  # field is '<PRI>version'
            s = str(pri % 8)
            sev[s] = sev.get(s, 0) + 1
            hosts.add(parts[2])
            apps.add(parts[3])
            if 'FAILED_AUTH' in l:
                failed += 1
        return {'line_count': len(lines), 'severity_counts': dict(sorted(sev.items())),
                'unique_hosts': len(hosts), 'unique_apps': sorted(apps),
                'failed_auth_count': failed}
    if name.startswith('06-'):
        lines, _ = read_lines(os.path.join(p, 'auth.log'))
        failed = sum(1 for l in lines if 'Failed password' in l)
        accepted = sum(1 for l in lines if 'Accepted password' in l)
        invalid = sorted({l.split('invalid user ')[1].split(' from')[0]
                         for l in lines if 'Failed password' in l})
        hc = {}
        for l in lines:
            h = l.split(' ')[3]  # fields: $1=Mon $2=day $3=time $4=host
            hc[h] = hc.get(h, 0) + 1
        th, tn = top_by_count(hc)
        return {'line_count': len(lines), 'failed_password_count': failed,
                'accepted_password_count': accepted, 'unique_invalid_users': invalid,
                'top_host': th, 'top_host_count': tn}
    if name.startswith('07-'):
        lines, _ = read_lines(os.path.join(p, 'firewall-kernel.log'))
        block = sum(1 for l in lines if '[UFW BLOCK]' in l)
        protos, dpts, srcs = {}, {}, set()
        for l in lines:
            pr = l.split('PROTO=')[1].split(' ')[0]
            protos[pr] = protos.get(pr, 0) + 1
            dp = l.split('DPT=')[1]
            dpts[dp] = dpts.get(dp, 0) + 1
            srcs.add(l.split('SRC=')[1].split(' ')[0])
        td, tn = top_by_count(dpts)
        return {'line_count': len(lines), 'block_count': block,
                'allow_count': len(lines) - block,
                'proto_counts': dict(sorted(protos.items())),
                'unique_src_ips': len(srcs), 'top_dpt': td, 'top_dpt_count': tn}
    if name.startswith('08-'):
        lines, _ = read_lines(os.path.join(p, 'web-access.log'))
        st, pa, ips = {}, {}, set()
        for l in lines:
            ips.add(l.split(' ')[0])
            s = l.split('" ')[1].split(' ')[0]
            st[s] = st.get(s, 0) + 1
            q = l.split('"GET ')[1].split(' ')[0]
            pa[q] = pa.get(q, 0) + 1
        tp, tn = top_by_count(pa)
        return {'request_count': len(lines), 'status_counts': dict(sorted(st.items())),
                'unique_ips': len(ips), 'count_404': st.get('404', 0),
                'top_path': tp, 'top_path_count': tn}
    if name.startswith('09-'):
        lines, _ = read_lines(os.path.join(p, 'tz-offset-mixed.jsonl'))
        recs = [json.loads(l) for l in lines if l.strip()]
        day, offs = {}, set()
        for r in recs:
            dt = datetime.datetime.fromisoformat(r['ts']).astimezone(datetime.timezone.utc)
            k = dt.strftime('%Y-%m-%d')
            day[k] = day.get(k, 0) + 1
            offs.add(r['ts'][-6:])
        earliest = min(datetime.datetime.fromisoformat(r['ts'])
                       .astimezone(datetime.timezone.utc)
                       .strftime('%Y-%m-%dT%H:%M:%SZ') for r in recs)
        return {'record_count': len(recs), 'utc_day_counts': dict(sorted(day.items())),
                'unique_offsets': sorted(offs), 'earliest_utc_ts': earliest}
    if name.startswith('10-'):
        lines, _ = read_lines(os.path.join(p, 'malformed-boundary.csv'))
        valid = malformed = dups = 0
        seen = set()
        for l in lines[1:]:
            row = next(csv.reader([l]))
            ok = len(row) == 6 and row[1] != '' and row[4] in ('success', 'failure')
            if ok:
                valid += 1
                t = tuple(row)
                if t in seen:
                    dups += 1
                else:
                    seen.add(t)
            else:
                malformed += 1
        return {'total_lines': len(lines), 'valid_rows': valid,
                'malformed_rows': malformed, 'duplicate_extra_rows': dups,
                'expected_columns': 6}
    raise SystemExit('unknown dataset %s' % d)

TOTAL_KEY = {'01-': 'row_count', '02-': 'record_count', '03-': 'event_count',
             '04-': 'event_count', '05-': 'line_count', '06-': 'line_count',
             '07-': 'line_count', '08-': 'request_count', '09-': 'record_count',
             '10-': 'total_lines'}

for d in dirs:
    kd = json.load(open(os.path.join(BASE, d, 'answer-key.json'), encoding='utf-8'))
    kf = kd['facts']
    rf = recompute(d)
    mismatch = []
    for k, v in rf.items():
        if k not in kf:
            mismatch.append('%s: fact missing in key' % k)
        elif kf[k] != v:
            mismatch.append('%s: %s key=%r recomputed=%r' % (k, kf[k], v))
    check(not mismatch, '%s: all %d facts recomputed match (%s)'
          % (d, len(rf), mismatch[:3]))
    # Q1 cross-check: first integer in the Q1 answer == recomputed total
    q1 = str(kd['answers'].get('Q1', ''))
    m = re.search(r'\d+', q1)
    total = rf[TOTAL_KEY[d[:3]]]
    check(m is not None and int(m.group(0)) == total,
          '%s: Q1 answer (%s) matches recomputed total (%s)' % (d, q1, total))

print('')
print('verify_c09: %d checks passed, %d failed' % (NPASS, len(FAILURES)))
if FAILURES:
    for f in FAILURES:
        print('  FAIL %s' % f)
    sys.exit(1)
print('verify_c09: ALL CHECKS PASSED')
