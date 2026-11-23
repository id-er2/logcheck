#!/usr/bin/env python3
"""Offline SSH/auth and common web access-log summaries. Heuristics, not verdicts."""

import argparse
from collections import Counter
import ipaddress
import json
import re
import sys
from urllib.parse import unquote, urlsplit

MAX_BYTES = 5 * 1024 * 1024
MAX_LINES = 100000
WEB = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(\S+)\s+HTTP/[0-9.]+"\s+([0-9]{3})\s+(?:[0-9]+|-)')
SSH_FAILED = re.compile(r'\bFailed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?\S+ from (\S+) port \d+\b')
SSH_OK = re.compile(r'\bAccepted (?:password|publickey|keyboard-interactive/pam) for \S+ from (\S+) port \d+\b')
SSH_INVALID = re.compile(r'\bInvalid user \S+ from (\S+) port \d+\b')
SENSITIVE_PATHS = ('/.env', '/.git/', '/wp-login.php', '/xmlrpc.php', '/phpmyadmin')


class LogError(ValueError):
    pass


def address(value):
    try:
        if '%' in value:
            return None
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def path_flags(target):
    path = urlsplit(target).path if target.startswith(('http://', 'https://')) else target.split('?', 1)[0]
    # Bound decoding to two passes; avoid recursive decoding loops.
    path = unquote(unquote(path)).lower()
    flags = []
    if any(part == '..' for part in path.replace('\\', '/').split('/')):
        flags.append('path traversal pattern')
    if any(marker in path for marker in SENSITIVE_PATHS) or path.endswith('/.git'):
        flags.append('sensitive path probe pattern')
    return flags


def analyze(text, threshold=5, mode='auto'):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
        raise LogError('Input exceeds 5 MiB or is not text')
    if type(threshold) is not int or not 1 <= threshold <= 100000:
        raise LogError('Threshold must be between 1 and 100000')
    if mode not in ('auto', 'web', 'ssh'):
        raise LogError('Format must be auto, web or ssh')
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise LogError('Input exceeds 100000 lines')
    counts = Counter()
    failures, accepted, invalid = Counter(), Counter(), Counter()
    web_sources, statuses, flags = Counter(), Counter(), Counter()
    flag_sources = Counter()
    for line in lines:
        if not line.strip():
            counts['blank'] += 1
            continue
        counts['nonblank'] += 1
        match = WEB.match(line) if mode != 'ssh' else None
        if match:
            ip = address(match[1])
            status = int(match[4])
            if ip is None or not 100 <= status <= 599:
                counts['unparsed'] += 1
                continue
            counts['web'] += 1
            web_sources[ip] += 1
            statuses[str(status)] += 1
            try:
                patterns = path_flags(match[3])
            except ValueError:
                patterns = ['malformed request target']
            for pattern in patterns:
                flags[pattern] += 1
                flag_sources[ip] += 1
            continue
        parsed = False
        if mode != 'web':
            for regex, counter, kind in [(SSH_FAILED, failures, 'ssh_failed'),
                                          (SSH_OK, accepted, 'ssh_accepted'),
                                          (SSH_INVALID, invalid, 'ssh_invalid_user')]:
                match = regex.search(line)
                if match:
                    ip = address(match[1])
                    if ip:
                        counter[ip] += 1
                        counts[kind] += 1
                        parsed = True
                    break
        if not parsed:
            counts['unparsed'] += 1
    def ordered(counter):
        return [{'ip': ip, 'count': n} for ip, n in sorted(counter.items(), key=lambda x: (-x[1], x[0]))]
    return {'lines': len(lines), 'nonblank': counts['nonblank'], 'blank': counts['blank'],
            'unparsed': counts['unparsed'], 'web_requests': counts['web'],
            'ssh_failed': counts['ssh_failed'], 'ssh_accepted': counts['ssh_accepted'],
            'ssh_invalid_user': counts['ssh_invalid_user'], 'statuses': dict(sorted(statuses.items())),
            'ssh_failures_by_ip': ordered(failures), 'ssh_accepted_by_ip': ordered(accepted),
            'invalid_users_by_ip': ordered(invalid), 'web_requests_by_ip': ordered(web_sources),
            'path_patterns': dict(sorted(flags.items())), 'path_pattern_events_by_ip': ordered(flag_sources),
            'repeated_ssh_failures': [{'ip': ip, 'count': n} for ip, n in sorted(failures.items()) if n >= threshold],
            'threshold': threshold,
            'note': 'Counts cover the entire input, not a time window. Patterns are triage hints, not confirmed attacks. No network requests or changes were made.'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('file', nargs='?', help='UTF-8 log file, or stdin')
    p.add_argument('--format', choices=['auto', 'ssh', 'web'], default='auto')
    p.add_argument('--threshold', type=int, default=5, help='SSH failure count across the whole input')
    p.add_argument('--json', action='store_true')
    args = p.parse_args(argv)
    try:
        if args.file:
            with open(args.file, 'rb') as f: data = f.read(MAX_BYTES+1)
        else:
            data = sys.stdin.buffer.read(MAX_BYTES+1)
        if len(data) > MAX_BYTES: raise LogError('Input exceeds 5 MiB')
        result = analyze(data.decode('utf-8'), args.threshold, args.format)
    except (OSError, UnicodeError, LogError) as exc:
        error = str(exc) if isinstance(exc, LogError) else 'Could not read a UTF-8 log file'
        if args.json: print(json.dumps({'error': error}))
        else: print('logcheck: '+error, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result['note'])
        for key in ['lines','unparsed','web_requests','ssh_failed','ssh_accepted','ssh_invalid_user']:
            print(f'{key}: {result[key]}')
        print('HTTP statuses: '+json.dumps(result['statuses']))
        print('Path patterns: '+json.dumps(result['path_patterns']))
        print('Repeated SSH failures (whole input):')
        for row in result['repeated_ssh_failures']:
            print(f"  {row['ip']}: {row['count']}")
    return 0 if result['web_requests']+result['ssh_failed']+result['ssh_accepted']+result['ssh_invalid_user'] else 1


if __name__ == '__main__':
    sys.exit(main())
