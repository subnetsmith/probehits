# probehits

[![tests](https://github.com/subnetsmith/probehits/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/probehits/actions/workflows/ci.yml)

Reads an nginx, Apache, Caddy, Traefik or Nginx Proxy Manager access log and shows which bot probes for secret files (`.env`, `.git`, backups, database dumps) your server really answered, and how to fix each one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: probehits sample/access.log, with its real output on the included sample: two files from a .git folder and a database dump were sent, each with a fix, then the config lines that block hidden files" src="docs/demo-light.svg">
</picture>

## Install

```
pipx install git+https://github.com/subnetsmith/probehits
```

Python 3.11 or newer. No other dependencies.

## Use

On the web server, no arguments are needed. It reads every access log, rotated `.gz` ones too, in the current folder and in the usual places (`/var/log/nginx`, `apache2`, `httpd`, `caddy`, `traefik`, and Nginx Proxy Manager's `data/logs`), and says which ones it read:

```
sudo probehits
```

`sudo` is there because most systems do not let everyone read these logs. If `sudo` cannot find the command, use `sudo $(which probehits)`.

You can also name the logs, or read a container's log from a pipe (Caddy and Traefik only write one if access logs are switched on):

```
probehits /var/log/nginx/shop.access.log*
docker logs caddy 2>&1 | probehits -
```

The logs in `sample/` are made up. The picture above is a blog that forgot to hide two things, next to an app that answers every path with the same page. Add `--all` to also list the "200 OK" answers that were not counted, and why:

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

When the log alone cannot settle it, it says `CHECK` instead of `SENT`:

```
$ probehits sample/unsure.log
Read 4 requests, 3 probes for secret files

CHECK /index.php?page=../../../../etc/passwd  (system file in a query)
  in sample/unsure.log
  1846 bytes, 1 time, to 203.0.113.9
  2026-12-09 02:10 UTC
  most pages ignore this and answer as usual, but a broken one sends the file
  fix: open the address yourself: if you see lines like root:x:0:0, switch the app off until it is updated

CHECK means the log alone cannot tell: open the address and see if it is the real file.
Not counted: 1 refused, 0 got the site's normal page, 0 got an empty answer
Also 1 to status pages from this machine itself
```

If you publish a file on purpose, skip it:

```
$ probehits --ignore /db.sql sample/access.log | grep SENT
SENT  blog.example/.git/HEAD  (git folder)
SENT  blog.example/.git/config  (git folder)
```

`--json` prints every answer with its verdict, for scripts. Colours only show in a terminal, and `NO_COLOR=1` turns them off.

Exit codes: 0 nothing was sent, 1 something is marked SENT or CHECK, 2 wrong options, 3 a log could not be read or had no requests in it. So it fits in a cron job.

## Why it's useful

Every public site is asked for `/.env` and `/.git/config` all day, so the log is full of noise. The line that matters is the one where the server said yes. If you find it, you know which passwords to change, when the file got out, and which addresses took it.

## How it works

- Each log line is turned into the same few fields: client, host, path, status and size. If the lines do not name the host, each log file counts as its own site.
- The path is decoded twice and tidied, so `/%2eenv` and `//.env` count as `/.env`. Then it is matched against a list of secret file names.
- Only 200 and 206 answers that carry a body are kept. A 403 or 404 means the file did not get out.
- Many apps answer "200 OK" to every path. They send the same page each time, so the size gives it away: it is the same as the home page, or the same for two unrelated probes such as `/.env` and `/db.sql`. Those are not counted.
- Some of those apps write the path into the page, so each size is different. If a site answered three or more kinds of probe and never refused one, its results are marked `CHECK`.
- Status pages read by the machine itself (`127.0.0.1`) are normal monitoring and are not counted.
- Text from the log is stripped of control characters before printing, because attackers choose what goes in it.
- `tests/real-servers.sh` runs in CI: it starts real Apache, nginx, Caddy and Traefik containers with a forgotten `.env`, checks the logs they write, then adds the suggested block lines and checks that `/.env` is refused and `/.well-known/` still works.

## Limits

- It reads logs. It does not send requests, block anything or change your config.
- It judges by name, status and size. It cannot see what was in the file, so check each result yourself.
- Two real files that happen to have the same size as each other or as the home page are taken for the normal page. `--all` lists them.
- An app that answers everything can still be marked `SENT` by mistake: if it was only asked for one or two kinds of file, if pages are compressed for some visitors and not others, or if Apache logs `%O`, which counts headers too.
- If several sites share one log and its lines do not name the host, their results are mixed together.
- Behind another proxy, the addresses may be the proxy's and not the visitors'.
- The block lines cover hidden files and folders (names that start with a dot). In nginx, a `location ^~` or `location =` block for the same path wins over them. Move other files, such as `db.sql`, out of the web root.
- A file with a name that is not on the list is missed. A clean result only covers the days in the log.
- Custom log formats are skipped, and the number of skipped lines is shown.
- `wp-config.php` itself is not checked, because PHP normally runs it and sends an empty page. Copies such as `wp-config.php.bak` are.
- Nginx Proxy Manager's format is tested with sample lines, not with a running copy.

## Run the tests

```
pip install . pytest
pytest
sh tests/real-servers.sh    # needs Docker
```

Only use on logs from systems you own or have permission to test.
