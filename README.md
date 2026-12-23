# logcheck

Summarize common SSH authentication logs and Apache/Nginx-style access
logs offline. Python 3.9+, standard library only. No network requests,
changes to services, blocks or automatic incident response.

## Usage

```
git clone https://github.com/id-er2/logcheck.git
cd logcheck
python3 logcheck.py auth.log
python3 logcheck.py access.log --format web --json
python3 logcheck.py auth.log --format ssh --threshold 10
cat sample.log | python3 logcheck.py --json
```

The default `--format auto` recognizes either supported form on each
line. Use `web` or `ssh` to restrict parsing. Every unrecognized nonblank
line is counted as `unparsed`; check that number before relying on the
summary. The input must be UTF-8, no larger than 5 MiB or 100,000 lines.
Limits cause an error, not a partial result.

## What it counts

### SSH authentication

Recognizes common OpenSSH messages for failed password, public-key and
keyboard-interactive/PAM authentication, accepted authentication, and
invalid-user messages. Counts are grouped by the source IP in the line.

`--threshold` marks sources with at least that many failed authentication
messages across the entire input, not within a time window. Default 5,
allowed range 1 through 100,000. The report never calls that a confirmed
brute-force attack. Retries, NAT and legitimate mistakes can explain
repeated failures. Accepted authentication is counted separately; it is
not labeled a compromise.

Invalid-user lines can accompany failed-authentication lines from the
same attempt. They remain a separate counter and are not added to the
failed-authentication count. Lines are counted, not unique login
attempts, and duplicates in the input remain duplicates.

### Web access logs

Recognizes common/combined access-log prefixes containing a literal
IPv4/IPv6 client address, bracketed timestamp, quoted request line, status
and byte count. Counts requests by source IP and HTTP status.

A small set of path patterns is reported for triage:

- `..` path segments, including up to two rounds of percent decoding
- `.env`, `.git`, WordPress login/XML-RPC and phpMyAdmin path patterns

These paths can be legitimate. A pattern match is neither proof of an
attack nor proof that an exploit worked. Query strings are excluded
from path-pattern checks. Custom formats, JSON logs, hostnames instead
of IPs, broken request lines and other authentication formats may not
parse. The tool does not infer the real client behind a proxy or read
forwarded headers.

## Output

Text output gives headline counts, HTTP status counts, path-pattern
counts and repeated SSH-failure sources. JSON includes per-IP counts for
web requests, accepted/failed SSH messages, invalid-user messages and
path-pattern events. An event with two path patterns contributes twice
to the path-pattern event count.

No raw usernames, request paths or log lines are printed. IP addresses
are included, so this is not anonymization or a privacy guarantee.
Use synthetic or suitably sanitized logs when sharing examples. Do not
send private production logs or secrets to a chat bot.

No files are written. Your terminal or shell can retain output. There
is no timestamp correlation or time-window rate detection; all counts
cover only the file or text you supplied.

## Sample output

    $ python3 logcheck.py auth.log --threshold 2
    Counts cover the entire input, not a time window. Patterns are triage hints, not confirmed attacks. No network requests or changes were made.
    lines: 4
    unparsed: 0
    web_requests: 0
    ssh_failed: 3
    ssh_accepted: 1
    ssh_invalid_user: 0
    HTTP statuses: {}
    Path patterns: {}
    Repeated SSH failures (whole input):
      203.0.113.7: 3

`--threshold` defaults to 10, so a small log prints the "Repeated SSH failures"
heading with nothing under it. Pass a lower threshold to see the repeats.

## Exit codes

- `0`: at least one supported line parsed, whether patterns were found or not
- `1`: no supported lines parsed
- `2`: unreadable input, invalid UTF-8, invalid options or limits exceeded

With `--json`, runtime errors contain an `error` field. CLI syntax errors
use argparse's normal usage output.

## Tests

```
python3 -m unittest -v test_logcheck
```

Synthetic tests cover common/combined log prefixes, IPv4/IPv6, SSH
message types, thresholds, path patterns, format selection, unparsed
counts, input limits, JSON and exit codes. No network access is used.

## License

MIT. See [LICENSE](LICENSE).
