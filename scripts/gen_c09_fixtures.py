#!/usr/bin/env python3
"""C09 generator: ten synthetic training datasets under fixtures/datasets/.

Deterministic (SEED fixed). Every value is fictional:
  * domains use the reserved .invalid TLD (RFC 6761)
  * IPs use RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) plus 127.0.0.1 where loopback is meant
  * names come from an invented pool; the company "Meridian & Vale
    Consulting" is fictional.

Regenerate:  python3 scripts/gen_c09_fixtures.py
Verify:      python3 scripts/verify_c09.py   (independent recompute)
"""
import csv
import datetime
import io
import json
import os
import random
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.abspath(os.path.join(HERE, '..', 'fixtures', 'datasets'))
SEED = 20261218
rng = random.Random(SEED)

COMPANY = "Meridian & Vale Consulting"
DOMAIN = "meridianvale.invalid"
HOSTS = ["vpn-01", "fw-01", "web-01", "mail-01", "ws-01", "db-01"]
USERS = ["Imogen Hartwell", "Casimir Bell", "Nadia Okafor", "Bertram Quill",
         "Solveig Marchetti", "Ravi Anand", "Theodora Vance", "Emile Fontaine",
         "Beatrix Osei", "Godfrey Lindqvist", "Mariposa Cruz", "Wendell Achebe"]
TESTNETS = ["192.0.2", "198.51.100", "203.0.113"]
BASE_DT = datetime.datetime(2026, 12, 14, 0, 0, 0)

REGISTRY = []  # (dirname, fmt, records, purpose)


def tip():
    return "%s.%d" % (rng.choice(TESTNETS), rng.randint(2, 254))


def ts_at(minute):
    return (BASE_DT + datetime.timedelta(minutes=minute)).strftime('%Y-%m-%dT%H:%M:%SZ')


def top_by_count(counter):
    """(key, count) with ties broken alphabetically — same rule in verifier."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[0]


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def emit(num, slug, fmt, purpose, data_files, exercises, facts, records):
    dirname = '%02d-%s' % (num, slug)
    d = os.path.join(BASE, dirname)
    os.makedirs(d, exist_ok=True)
    for name, content in sorted(data_files.items()):
        p = os.path.join(d, name)
        if isinstance(content, bytes):
            with open(p, 'wb') as f:
                f.write(content)
        else:
            write_text(p, content)
    ex = ['# Dataset %02d — %s' % (num, purpose.split(':')[0]), '']
    ex += ['Format: %s. Fictional company: %s. All names, hosts, domains' % (fmt, COMPANY),
           '(*.invalid reserved TLD) and IPs (RFC 5737 documentation ranges) are',
           'synthetic; nothing here describes real people or systems.', '']
    ex += ['## Exercises', '']
    for qid, q, _a in exercises:
        ex += ['### %s' % qid, '', q, '']
    write_text(os.path.join(d, 'exercises.md'), '\n'.join(ex))
    key = {'dataset': dirname, 'format': fmt,
           'generated_by': 'scripts/gen_c09_fixtures.py', 'seed': SEED,
           'answers': {qid: str(a) for qid, _q, a in exercises},
           'facts': facts}
    write_text(os.path.join(d, 'answer-key.json'),
               json.dumps(key, indent=2, sort_keys=True) + '\n')
    REGISTRY.append((dirname, fmt, records, purpose))
    print('generated %s (%s, %d records)' % (dirname, fmt, records))


def csv_text(rows, header):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\n')
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


# ---- 01 vpn-login-csv --------------------------------------------------
def d01():
    fail_reasons = ['bad_password', 'mfa_timeout', 'account_locked']
    rows, minute, fails = [], 0, {u: 0 for u in USERS}
    for _ in range(120):
        minute += rng.randint(1, 20)
        u = rng.choice(USERS)
        result = 'success' if rng.random() < 0.85 else 'failure'
        reason = '' if result == 'success' else rng.choice(fail_reasons)
        if result == 'failure':
            fails[u] += 1
        action = rng.choice(['connect', 'connect', 'reauth', 'disconnect'])
        rows.append([ts_at(minute), u, tip(),
                     'client-%02d.%s' % (rng.randint(1, 40), DOMAIN),
                     action, result, reason])
    header = ['timestamp', 'user', 'src_ip', 'client', 'action', 'result', 'reason']
    first, last = rows[0][0], rows[-1][0]
    top_user, top_n = top_by_count({u: c for u, c in fails.items() if c > 0})
    facts = {'row_count': 120, 'failure_count': sum(fails.values()),
             'unique_users': len({r[1] for r in rows}),
             'first_ts': first, 'last_ts': last,
             'top_fail_user': top_user, 'top_fail_user_count': top_n}
    exercises = [
        ('Q1', 'How many data rows (excluding the header) does the file contain?', 120),
        ('Q2', 'How many rows have result=failure?', facts['failure_count']),
        ('Q3', 'How many distinct users appear in the file?', facts['unique_users']),
        ('Q4', 'What is the timestamp of the first data row?', first),
        ('Q5', 'Which user has the most failed logins (ties: alphabetically first by full name)?', top_user),
    ]
    emit(1, 'vpn-login-csv', 'csv',
         'VPN login events, CSV. Teaches basic tabular filtering and counting.',
         {'vpn-login.csv': csv_text(rows, header)}, exercises, facts, 120)


# ---- 02 auth-events-jsonl ------------------------------------------------
def d02():
    events = ['session_open', 'session_close', 'sudo', 'failed_password', 'account_locked']
    weights = [30, 25, 20, 15, 10]
    rows, minute = [], 0
    for _ in range(100):
        minute += rng.randint(1, 18)
        ev = rng.choices(events, weights=weights)[0]
        u = rng.choice(USERS)
        rows.append({'ts': ts_at(minute), 'user': u, 'src_ip': tip(),
                     'event': ev, 'detail': 'synthetic event %s for %s' % (ev, u)})
    text = '\n'.join(json.dumps(r, sort_keys=True) for r in rows) + '\n'
    by_event = {}
    for r in rows:
        by_event[r['event']] = by_event.get(r['event'], 0) + 1
    facts = {'record_count': 100, 'by_event': dict(sorted(by_event.items())),
             'unique_users': len({r['user'] for r in rows}),
             'failed_password_count': by_event['failed_password'],
             'first_ts': rows[0]['ts'], 'last_ts': rows[-1]['ts']}
    exercises = [
        ('Q1', 'How many JSON records (lines) does the file contain?', 100),
        ('Q2', 'How many records have event=sudo?', by_event['sudo']),
        ('Q3', 'How many records have event=failed_password?', by_event['failed_password']),
        ('Q4', 'How many distinct users appear?', facts['unique_users']),
        ('Q5', 'What are the timestamps of the first and last record?',
         '%s .. %s' % (rows[0]['ts'], rows[-1]['ts'])),
    ]
    emit(2, 'auth-events-jsonl', 'jsonl',
         'Authentication events, JSON Lines. Teaches per-line JSON parsing.',
         {'auth-events.jsonl': text}, exercises, facts, 100)


# ---- 03 endpoint-events-json ------------------------------------------------
def d03():
    categories = ['process', 'network', 'file', 'registry', 'dns']
    doc = {'metadata': {'generator': 'chronicle-c09-synthetic',
                        'company': COMPANY, 'case_ref': 'CASE-2026-014'},
           'events': []}
    minute = 0
    for _ in range(90):
        minute += rng.randint(1, 16)
        doc['events'].append({
            'ts': ts_at(minute), 'host': rng.choice(HOSTS),
            'user': rng.choice(USERS), 'severity': rng.choices([1, 2, 3, 4, 5],
                weights=[10, 25, 35, 20, 10])[0],
            'category': rng.choice(categories),
            'message': 'synthetic endpoint observation'})
    text = json.dumps(doc, indent=1) + '\n'
    sev = {}
    for e in doc['events']:
        sev[str(e['severity'])] = sev.get(str(e['severity']), 0) + 1
    facts = {'event_count': 90, 'severity_counts': dict(sorted(sev.items())),
             'unique_hosts': len({e['host'] for e in doc['events']}),
             'categories': sorted({e['category'] for e in doc['events']}),
             'first_ts': doc['events'][0]['ts']}
    exercises = [
        ('Q1', 'How many events are in the events array?', 90),
        ('Q2', 'How many events have severity >= 4?',
         sev.get('4', 0) + sev.get('5', 0)),
        ('Q3', 'How many distinct hosts appear?', facts['unique_hosts']),
        ('Q4', 'Which categories appear (sorted, comma-separated)?',
         ', '.join(facts['categories'])),
        ('Q5', 'What is the case_ref in the metadata block?', 'CASE-2026-014'),
    ]
    emit(3, 'endpoint-events-json', 'json',
         'Endpoint security events, nested JSON document. Teaches JSONPath-style queries.',
         {'endpoint-events.json': text}, exercises, facts, 90)


# ---- 04 siem-export-xml ------------------------------------------------
def d04():
    outcomes = ['allow', 'deny', 'alert']
    protos = ['tcp', 'udp', 'icmp']
    events, minute = [], 0
    for _ in range(80):
        minute += rng.randint(1, 17)
        events.append({'ts': ts_at(minute), 'host': rng.choice(HOSTS),
                       'user': rng.choice(USERS),
                       'outcome': rng.choices(outcomes, weights=[50, 30, 20])[0],
                       'protocol': rng.choices(protos, weights=[60, 30, 10])[0],
                       'src_ip': tip()})
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<siem-export generator="chronicle-c09-synthetic" company=%s case-ref="CASE-2026-015">' % quoteattr(COMPANY)]
    for e in events:
        lines.append('  <event ts="%s" host="%s" user=%s outcome="%s" protocol="%s" src_ip="%s"/>'
                     % (e['ts'], e['host'], quoteattr(e['user']), e['outcome'], e['protocol'], e['src_ip']))
    lines.append('</siem-export>')
    text = '\n'.join(lines) + '\n'
    oc, pc = {}, {}
    for e in events:
        oc[e['outcome']] = oc.get(e['outcome'], 0) + 1
        pc[e['protocol']] = pc.get(e['protocol'], 0) + 1
    top_proto, _n = top_by_count(pc)
    facts = {'event_count': 80, 'outcome_counts': dict(sorted(oc.items())),
             'unique_src_ips': len({e['src_ip'] for e in events}),
             'top_protocol': top_proto, 'first_ts': events[0]['ts']}
    exercises = [
        ('Q1', 'How many <event> elements does the export contain?', 80),
        ('Q2', 'How many events have outcome=deny?', oc['deny']),
        ('Q3', 'How many distinct src_ip values appear?', facts['unique_src_ips']),
        ('Q4', 'Which protocol is most frequent (ties: alphabetical)?', top_proto),
        ('Q5', 'What is the case-ref attribute on the root element?', 'CASE-2026-015'),
    ]
    emit(4, 'siem-export-xml', 'xml',
         'SIEM export, XML. Teaches element/attribute parsing and escaping awareness.',
         {'siem-export.xml': text}, exercises, facts, 80)


# ---- 05 syslog-rfc5424 ------------------------------------------------
def d05():
    apps = ['sshd', 'sudo', 'ufw', 'cron']
    msgids = {'sshd': ['SESSION_OPENED', 'FAILED_AUTH', 'CONNECTION_CLOSED'],
              'sudo': ['SUDO_COMMAND', 'SUDO_FAILURE'],
              'ufw': ['UFW_BLOCK', 'UFW_ALLOW'],
              'cron': ['JOB_RUN', 'JOB_FAIL']}
    lines, minute = [], 0
    sevs = []
    for _ in range(70):
        minute += rng.randint(1, 19)
        app = rng.choice(apps)
        sev = rng.choices(range(8), weights=[5, 10, 30, 25, 15, 8, 4, 3])[0]
        pri = 10 * 8 + sev  # facility 10 (auth) * 8 + severity
        pid = rng.randint(300, 9999)
        msgid = rng.choice(msgids[app])
        host = rng.choice(HOSTS)
        lines.append('<%d>1 %s %s %s %d %s - synthetic syslog message for training'
                     % (pri, ts_at(minute), host, app, pid, msgid))
        sevs.append(sev)
    text = '\n'.join(lines) + '\n'
    sev_counts = {}
    for s in sevs:
        sev_counts[str(s)] = sev_counts.get(str(s), 0) + 1
    used_apps = sorted({l.split(' ')[3] for l in lines})
    facts = {'line_count': 70, 'severity_counts': dict(sorted(sev_counts.items())),
             'unique_hosts': len({l.split(' ')[2] for l in lines}),
             'unique_apps': used_apps, 'failed_auth_count':
             sum(1 for l in lines if 'FAILED_AUTH' in l)}
    exercises = [
        ('Q1', 'How many syslog lines does the file contain?', 70),
        ('Q2', 'How many lines carry severity 3 (err; sev = PRI mod 8)?', sev_counts.get('3', 0)),
        ('Q3', 'Which applications appear (sorted, comma-separated)?', ', '.join(used_apps)),
        ('Q4', 'How many lines have msgid FAILED_AUTH?', facts['failed_auth_count']),
        ('Q5', 'Decode the PRI of the first line: what facility and severity?',
         'facility 10 (auth), severity %d' % sevs[0]),
    ]
    emit(5, 'syslog-rfc5424', 'syslog',
         'RFC 5424 syslog. Teaches PRI decoding and structured timestamp handling.',
         {'syslog.log': text}, exercises, facts, 70)


# ---- 06 authlog-classic ------------------------------------------------
def d06():
    lines, minute = [], 0
    invalid_users = sorted(rng.sample(USERS, 6))
    for _ in range(80):
        minute += rng.randint(1, 18)
        t = (BASE_DT + datetime.timedelta(minutes=minute))
        stamp = t.strftime('Dec %d %H:%M:%S')  # classic syslog: no year
        host = rng.choice(HOSTS)
        pid = rng.randint(300, 9999)
        kind = rng.choices(['failed', 'accepted', 'session'],
                           weights=[40, 30, 30])[0]
        if kind == 'failed':
            msg = 'Failed password for invalid user %s from %s port %d ssh2' % (
                rng.choice(invalid_users), tip(), rng.randint(1024, 65000))
        elif kind == 'accepted':
            msg = 'Accepted password for %s from %s port %d ssh2' % (
                rng.choice(USERS), tip(), rng.randint(1024, 65000))
        else:
            msg = 'session opened for user %s by (uid=0)' % rng.choice(USERS)
        lines.append('%s %s sshd[%d]: %s' % (stamp, host, pid, msg))
    text = '\n'.join(lines) + '\n'
    failed = sum(1 for l in lines if 'Failed password' in l)
    accepted = sum(1 for l in lines if 'Accepted password' in l)
    used_invalid = sorted({l.split('invalid user ')[1].split(' from')[0]
                           for l in lines if 'Failed password' in l})
    host_counts = {}
    for l in lines:
        h = l.split(' ')[3]  # fields: $1=Mon $2=day $3=time $4=host
        host_counts[h] = host_counts.get(h, 0) + 1
    top_host, top_n = top_by_count(host_counts)
    facts = {'line_count': 80, 'failed_password_count': failed,
             'accepted_password_count': accepted,
             'unique_invalid_users': used_invalid, 'top_host': top_host,
             'top_host_count': top_n}
    exercises = [
        ('Q1', 'How many lines does the file contain?', 80),
        ('Q2', 'How many lines report a failed password?', failed),
        ('Q3', 'Which invalid users were targeted (sorted, comma-separated)?',
         ', '.join(used_invalid)),
        ('Q4', 'Which host emits the most lines (ties: alphabetical)?', top_host),
        ('Q5', 'Classic syslog timestamps carry no year. Per docs/plan.md, '
               'which year must an importer assume for this fixture, and why?',
         '2026 — the fixture is dated Dec 2026 and the plan fixes fixture '
         'timestamps to the project year; the importer must inject the year '
         'and normalise to UTC RFC3339.'),
    ]
    emit(6, 'authlog-classic', 'auth',
         'Classic BSD-syslog auth.log. Teaches missing-year timestamp handling.',
         {'auth.log': text}, exercises, facts, 80)


# ---- 07 firewall-kernel-log ------------------------------------------------
def d07():
    lines, minute = [], 0
    dpts = [22, 80, 443, 3389, 8080]
    for _ in range(75):
        minute += rng.randint(1, 16)
        verdict = 'BLOCK' if rng.random() < 0.8 else 'ALLOW'
        lines.append('%s fw-01 kernel: [UFW %s] IN=eth0 OUT= '
                     'MAC=00:00:00:00:00:00 SRC=%s DST=203.0.113.10 LEN=60 '
                     'PROTO=%s SPT=%d DPT=%d'
                     % (ts_at(minute), verdict, tip(),
                        rng.choices(['tcp', 'udp', 'icmp'], weights=[60, 30, 10])[0],
                        rng.randint(1024, 65000), rng.choice(dpts)))
    text = '\n'.join(lines) + '\n'
    block = sum(1 for l in lines if '[UFW BLOCK]' in l)
    protos = {}
    dpt_counts = {}
    for l in lines:
        p = l.split('PROTO=')[1].split(' ')[0]
        protos[p] = protos.get(p, 0) + 1
        d = l.split('DPT=')[1]
        dpt_counts[d] = dpt_counts.get(d, 0) + 1
    top_dpt, top_n = top_by_count(dpt_counts)
    facts = {'line_count': 75, 'block_count': block,
             'allow_count': 75 - block,
             'proto_counts': dict(sorted(protos.items())),
             'unique_src_ips': len({l.split('SRC=')[1].split(' ')[0] for l in lines}),
             'top_dpt': top_dpt, 'top_dpt_count': top_n}
    exercises = [
        ('Q1', 'How many kernel log lines are in the file?', 75),
        ('Q2', 'How many lines are UFW BLOCK verdicts?', block),
        ('Q3', 'How many lines carry PROTO=tcp?', protos['tcp']),
        ('Q4', 'How many distinct SRC addresses appear?', facts['unique_src_ips']),
        ('Q5', 'Which destination port is most frequent (ties: alphabetically '
               'first as a string)?', top_dpt),
    ]
    emit(7, 'firewall-kernel-log', 'firewall',
         'UFW-style kernel firewall log. Teaches key=value field extraction.',
         {'firewall-kernel.log': text}, exercises, facts, 75)


# ---- 08 web-access-combined ------------------------------------------------
def d08():
    paths = ['/index.html', '/portal/login', '/portal/dashboard',
             '/api/v1/status', '/assets/style.css', '/missing/page']
    lines, minute = [], 0
    for _ in range(85):
        minute += rng.randint(1, 15)
        t = BASE_DT + datetime.timedelta(minutes=minute)
        stamp = t.strftime('%d/%b/%Y:%H:%M:%S +0000')
        status = rng.choices([200, 301, 404, 500], weights=[60, 10, 20, 10])[0]
        path = '/missing/page' if status == 404 else rng.choice(paths[:-1])
        lines.append('%s - - [%s] "GET %s HTTP/1.1" %d %d '
                     '"https://%s/portal" "ChronicleTrain/1.0 (synthetic)"'
                     % (tip(), stamp, path, status,
                        rng.randint(200, 9000), DOMAIN))
    text = '\n'.join(lines) + '\n'
    status_counts, path_counts = {}, {}
    for l in lines:
        st = l.split('" ')[1].split(' ')[0]
        status_counts[st] = status_counts.get(st, 0) + 1
        p = l.split('"GET ')[1].split(' ')[0]
        path_counts[p] = path_counts.get(p, 0) + 1
    top_path, top_n = top_by_count(path_counts)
    facts = {'request_count': 85,
             'status_counts': dict(sorted(status_counts.items())),
             'unique_ips': len({l.split(' ')[0] for l in lines}),
             'count_404': status_counts.get('404', 0),
             'top_path': top_path, 'top_path_count': top_n}
    exercises = [
        ('Q1', 'How many request lines does the access log contain?', 85),
        ('Q2', 'How many requests returned status 404?', status_counts.get('404', 0)),
        ('Q3', 'How many distinct client IPs appear?', facts['unique_ips']),
        ('Q4', 'Which path was requested most often (ties: alphabetical)?', top_path),
        ('Q5', 'What user agent string do all requests carry?',
         'ChronicleTrain/1.0 (synthetic)'),
    ]
    emit(8, 'web-access-combined', 'web',
         'Apache combined log format. Teaches quoted-field parsing.',
         {'web-access.log': text}, exercises, facts, 85)


# ---- 09 tz-offset-mixed ------------------------------------------------
def d09():
    offs = ['+00:00', '+05:30', '-08:00', '+01:00', '+09:00', '-05:00']
    records, minute = [], 0
    for _ in range(60):
        minute += rng.randint(2, 45)
        utc = BASE_DT + datetime.timedelta(minutes=minute)
        off = rng.choice(offs)
        sign = 1 if off[0] == '+' else -1
        h, m = off[1:].split(':')
        local = utc + sign * datetime.timedelta(hours=int(h), minutes=int(m))
        records.append({'ts': local.strftime('%Y-%m-%dT%H:%M:%S') + off,
                        'user': rng.choice(USERS),
                        'msg': 'synthetic timestamp with offset'})
    text = '\n'.join(json.dumps(r, sort_keys=True) for r in records) + '\n'
    day_counts = {}
    for r in records:
        dt = datetime.datetime.fromisoformat(r['ts']).astimezone(datetime.timezone.utc)
        k = dt.strftime('%Y-%m-%d')
        day_counts[k] = day_counts.get(k, 0) + 1
    used_offs = sorted({r['ts'][-6:] for r in records})
    facts = {'record_count': 60,
             'utc_day_counts': dict(sorted(day_counts.items())),
             'unique_offsets': used_offs,
             'earliest_utc_ts': min(datetime.datetime.fromisoformat(r['ts'])
                                    .astimezone(datetime.timezone.utc)
                                    .strftime('%Y-%m-%dT%H:%M:%SZ') for r in records)}
    exercises = [
        ('Q1', 'How many records does the file contain?', 60),
        ('Q2', 'After normalising to UTC, which calendar days are spanned '
               '(sorted, comma-separated)?', ', '.join(sorted(day_counts))),
        ('Q3', 'How many events fall on 2026-12-14 UTC?',
         day_counts.get('2026-12-14', 0)),
        ('Q4', 'Which distinct UTC offsets appear (sorted)?', ', '.join(used_offs)),
        ('Q5', 'What is the earliest event expressed in UTC RFC3339?',
         facts['earliest_utc_ts']),
    ]
    emit(9, 'tz-offset-mixed', 'jsonl',
         'Mixed UTC offsets, JSON Lines. Feeds C04 normalisation exercises.',
         {'tz-offset-mixed.jsonl': text}, exercises, facts, 60)


# ---- 10 malformed-boundary ------------------------------------------------
def d10():
    good, minute = [], 0
    for _ in range(40):
        minute += rng.randint(2, 30)
        good.append([ts_at(minute), rng.choice(USERS), tip(),
                     rng.choice(['connect', 'reauth']),
                     rng.choice(['success', 'failure']), ''])
    # anomalies: empty user, extra column, truncated tail + 3 exact dupes
    empty_user = [ts_at(minute + 1), '', tip(), 'connect', 'success', '']
    extra_col = [ts_at(minute + 2), rng.choice(USERS), tip(), 'connect',
                 'success', '', 'unexpected-extra-field']
    duplicates = [good[0][:], good[1][:], good[2][:]]
    header = ['timestamp', 'user', 'src_ip', 'action', 'result', 'reason']
    # Mixed line endings: first block CRLF, second block LF; UTF-8 BOM at
    # file start; truncated final line with no trailing newline.
    buf1 = io.StringIO()
    w1 = csv.writer(buf1, lineterminator='\r\n')
    w1.writerow(header)
    for r in good[:20]:
        w1.writerow(r)
    crlf_part = buf1.getvalue()
    buf2 = io.StringIO()
    w2 = csv.writer(buf2, lineterminator='\n')
    for r in [empty_user, extra_col] + duplicates:
        w2.writerow(r)
    for r in good[20:]:
        w2.writerow(r)
    lf_part = buf2.getvalue()
    raw = ('\ufeff' + crlf_part + lf_part + '2026-12-14T05:1').encode('utf-8')
    facts = {'total_lines': 47, 'valid_rows': 43, 'malformed_rows': 3,
             'duplicate_extra_rows': 3, 'expected_columns': 6,
             'encoding_notes': 'UTF-8 BOM; mixed CRLF/LF line endings; '
                               'final line truncated mid-field, no trailing newline'}
    exercises = [
        ('Q1', 'How many physical lines does the file contain?', 47),
        ('Q2', 'How many rows pass structural validation (exactly 6 columns, '
               'non-empty user, result in success/failure)? Note: the duplicate '
               'rows are structurally valid, so they count here.', 43),
        ('Q3', 'How many rows fail structural validation (empty user, extra '
               'column, truncated tail)?', 3),
        ('Q4', 'How many duplicate rows were injected beyond the first '
               'occurrence? (Identical after field parsing; their line endings '
               'differ, which is part of the exercise.)', 3),
        ('Q5', 'Name the two byte-level encoding quirks a robust parser must '
               'survive in this file.',
         'A UTF-8 BOM at file start, and mixed CRLF/LF line endings '
         '(plus a truncated final line without trailing newline).'),
    ]
    emit(10, 'malformed-boundary', 'csv',
         'Malformed/boundary CSV. Feeds C03 parser-robustness exercises.',
         {'malformed-boundary.csv': raw}, exercises, facts, 47)


def write_readme():
    lines = ['# fixtures/datasets — C09 synthetic training datasets', '',
             'Ten fictional datasets for training the Chronicle evidence-timeline '
             'app. Generated deterministically by',
             '`scripts/gen_c09_fixtures.py` (seed %d); verify with '
             '`python3 scripts/verify_c09.py`.' % SEED, '',
             'Every dataset directory contains: the data file(s), '
             '`exercises.md` (questions) and',
             '`answer-key.json` (answers + machine-checkable facts). All names, '
             'hosts, domains',
             '(*.invalid, RFC 6761 reserved) and IPs (RFC 5737 documentation '
             'ranges) are synthetic.', '',
             '| Dataset | Format | Records | Purpose |',
             '|---|---|---|---|']
    for dirname, fmt, records, purpose in REGISTRY:
        lines.append('| %s | %s | %d | %s |' % (dirname, fmt, records, purpose))
    lines += ['', 'Importer format coverage (plan.md section 5): csv (01, 10), '
              'jsonl (02, 09), json (03),', 'xml (04), syslog (05), auth (06), '
              'firewall (07), web (08).', '']
    write_text(os.path.join(BASE, 'README.md'), '\n'.join(lines))
    print('wrote README.md index')


def main():
    if os.path.isdir(BASE):
        import shutil
        for name in os.listdir(BASE):
            p = os.path.join(BASE, name)
            if os.path.isdir(p) and name[:2].isdigit():
                shutil.rmtree(p)  # regenerate only generated dataset dirs
    os.makedirs(BASE, exist_ok=True)
    for fn in (d01, d02, d03, d04, d05, d06, d07, d08, d09, d10):
        fn()
    write_readme()
    print('done: %d datasets under %s' % (len(REGISTRY), BASE))


if __name__ == '__main__':
    main()
