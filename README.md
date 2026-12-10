# probehits

[![tests](https://github.com/subnetsmith/probehits/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/probehits/actions/workflows/ci.yml)

Reads an nginx, Apache, Caddy, Traefik or Nginx Proxy Manager access log and shows which bot probes for secret files (`.env`, `.git`, backups, database dumps) your server really answered.

```
$ probehits sample/access.log
Read 76 requests, 42 probes for secret files

SENT  blog.example/.git/HEAD  (git folder)
  21 bytes, 1 time, to 203.0.113.9
  2026-12-08 03:30 UTC
  the whole source code and its history can be rebuilt from it

SENT  blog.example/.git/config  (git folder)
  266 bytes, 3 times, to 192.0.2.77, 198.51.100.23, 203.0.113.9
  first 2026-12-08 03:14 UTC, last 2026-12-08 19:23 UTC
  the whole source code and its history can be rebuilt from it

SENT  blog.example/db.sql  (database dump)
  48211 bytes, 1 time, to 192.0.2.77
  2026-12-08 19:23 UTC
  holds the site's data, often with user accounts

Treat every password and key in these files as known: change them, then block the path.
Not counted: 26 refused, 10 got the site's normal page, 1 got an empty answer
```

## Install

```
pipx install git+https://github.com/subnetsmith/probehits
```

Python 3.11 or newer. No other dependencies.

## Use

The log in `sample/access.log` is made up: a blog that forgot to hide two things, and an app that answers every path with the same page.

Add `--all` to also list the "200 OK" answers that were not counted, and why:

```
$ probehits --all sample/access.log | tail -12
Not counted: 26 refused, 10 got the site's normal page, 1 got an empty answer
  same page     1377 bytes  app.example/.aws/credentials
  same page     1377 bytes  app.example/.env
  same page     1377 bytes  app.example/.env.production
  same page     1377 bytes  app.example/.git/config
  same page     1377 bytes  app.example/backup.zip
  same page     1377 bytes  app.example/db.sql
  same page     1377 bytes  app.example/docker-compose.yml
  same page     1377 bytes  app.example/phpinfo.php
  same page     1377 bytes  app.example/server-status
  same page     1377 bytes  app.example/wp-config.php.bak
  empty            0 bytes  blog.example/dump.sql
```

Read from a pipe with `-`. Without the files that got out, the log is clean:

```
$ grep -v '\.git\|db.sql' sample/access.log | probehits -
Read 67 requests, 33 probes for secret files

No secret file was sent.
Not counted: 24 refused, 8 got the site's normal page, 1 got an empty answer
```

If you publish a file on purpose, skip it:

```
$ probehits --ignore /db.sql sample/access.log | grep SENT
SENT  blog.example/.git/HEAD  (git folder)
SENT  blog.example/.git/config  (git folder)
SENT  blog.example/db.sql  (database dump)
```

On a server: `probehits /var/log/nginx/access.log*`. Rotated `.gz` logs work too.

Exit codes: 0 nothing was sent, 1 a secret file was sent, 2 wrong options, 3 a file could not be read or had no requests in it. So it fits in a cron job.

## Why it's useful

Every public site is asked for `/.env` and `/.git/config` all day, so the log is full of noise. The one line that matters is the one where the server said yes. If you find it, you know which passwords to change, when the file got out, and who took it.

## How it works

- Each log line is turned into the same few fields: client, host, path, status and size.
- The path is decoded twice and tidied, so `/%2eenv` and `//.env` count as `/.env`. Then it is matched against a short list of secret file names.
- Only 200 and 206 answers to requests that carry a body are kept. A 403 or 404 means the file did not get out.
- Many apps answer "200 OK" to every path. They send the same page each time, so the size gives it away: it is the same as the home page, or the same for two unrelated probes such as `/.env` and `/db.sql`. Those are not counted.
- Text from the log is stripped of control characters before printing, because attackers choose what goes in it.

## Limits

- It reads logs. It does not send requests, block anything or fix your config.
- It judges by name, status and size. It cannot see what was in the file, so check each result yourself.
- An "answers everything" app whose page changes size on each request can be flagged by mistake. So can one behind Apache's `%O` size field, which counts headers too.
- Plain nginx logs do not name the host. If several sites share one log file, their results are mixed together.
- A file with a name that is not on the list is missed. A clean result only covers the days in the log.
- Custom log formats are skipped, and the number of skipped lines is shown.
- `wp-config.php` itself is not checked, because PHP normally runs it and sends an empty page. Copies such as `wp-config.php.bak` are.

## Run the tests

```
pip install . pytest
pytest
```

The automatic tests also start a real nginx and check the log it writes.

Only use on logs from systems you own or have permission to test.
