import gzip
import json
import time

import pytest

from probehits import Log, classify, main, parse_line, parse_time


def line(path, status=200, size=500, client="203.0.113.9", method="GET"):
    return (f'{client} - - [08/Dec/2026:03:14:07 +0000] "{method} {path} HTTP/1.1" '
            f'{status} {size} "-" "curl/8.0"')


def verdicts(*lines, ignore=()):
    log = Log(ignore)
    for text in lines:
        log.add(text)
    return {hit.path: log.verdict(hit) for hit in log.hits.values()}


# --- reading each log format

def test_reads_every_format():
    caddy = json.dumps({"ts": 1796699647.5, "status": 200, "size": 500, "request": {
        "remote_ip": "192.0.2.1", "client_ip": "203.0.113.9", "method": "GET",
        "host": "example.com", "uri": "/.env"}})
    traefik = json.dumps({"ClientHost": "203.0.113.9", "RequestHost": "example.com",
        "StartUTC": "2026-12-08T03:14:07.123456789Z", "RequestMethod": "GET",
        "RequestPath": "/.env", "DownstreamStatus": 200, "DownstreamContentSize": 500})
    npm = ('[08/Dec/2026:03:14:07 +0000] - 200 200 - GET https example.com "/.env" '
           '[Client 203.0.113.9] [Length 500] [Gzip -] [Sent-to 192.0.2.5] "curl/8.0" "-"')
    npm_standard = ('[08/Dec/2026:03:14:07 +0000] 200 - GET https example.com "/.env" '
                    '[Client 203.0.113.9] [Length 500] [Gzip -] "curl/8.0" "-"')
    vhost = "example.com:443 " + line("/.env")
    for text in (caddy, traefik, npm, npm_standard, vhost):
        req = parse_line(text)
        assert (req.client, req.host, req.target, req.status, req.size) == (
            "203.0.113.9", "example.com", "/.env", 200, 500)
        assert parse_time(req.time).strftime("%Y-%m-%d") == "2026-12-08"
    assert parse_line(line("/.env")).host == ""


def test_escaped_quote_in_a_request():
    assert parse_line(line(r'/a\"b')).target == r'/a\"b'


def test_bad_lines_are_skipped():
    for text in (
        "", "hello", "{", "{}", '{"request": 5}', '{"request": {"uri": 1}, "status": "200"}',
        '{"a":' + "[" * 60000, line("/" + "a" * 70000),
        '203.0.113.9 - - [08/Dec/2026:03:14:07 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"',
    ):
        assert parse_line(text) is None, text[:60]


def test_hostile_line_is_not_slow():
    start = time.perf_counter()
    parse_line('1.1.1.1 - - [x] "GET ' + "a" * 60000)
    parse_line("a:1" * 20000)
    parse_line("[x] " + "a" * 60000)
    assert time.perf_counter() - start < 1


def test_bad_time_is_none():
    for value in (None, "nonsense", "99/Dec/2026:00:00:00 +0000", 1e30):
        assert parse_time(value) is None


# --- what counts as a probe

@pytest.mark.parametrize("target,kind", [
    ("/.env", "env file"),
    ("/api/.env.production", "env file"),
    ("/%2eenv", "env file"),
    ("/%252eenv", "env file"),
    ("//.git/config", "git folder"),
    ("/./.GIT/HEAD", "git folder"),
    ("/.svn/entries", "svn/hg folder"),
    ("/.aws/credentials", "key or login file"),
    ("/backup.sql.gz", "database dump"),
    ("/backup-2026.tar.gz", "site backup"),
    ("/wp-config.php.bak", "config copy"),
    ("/.wp-config.php.swp", "config copy"),
    ("/docker-compose.yml", "app config"),
    ("/actuator/heapdump", "debug page"),
    ("/view?file=..%2f..%2fetc%2fpasswd", "system file"),
])
def test_probes(target, kind):
    assert classify(target)[0] == kind


@pytest.mark.parametrize("target", [
    "/", "/index.html", "/.env.example", "/.well-known/security.txt", "/team/repo.git/HEAD",
    "/environment", "/app.js", "/downloads/setup.zip", "/?next=/.env", "/robots.txt", "/wp-config.php",
])
def test_normal_paths(target):
    assert classify(target) is None


# --- was it really sent?

def test_real_file_is_sent():
    assert verdicts(line("/", size=9000), line("/.env", size=312)) == {"/.env": "sent"}


def test_refused_head_and_empty_are_not_sent():
    assert verdicts(line("/.env", status=404), line("/.env", status=403),
                    line("/.env", method="HEAD", size=0)) == {}
    assert verdicts(line("/.env", size=0)) == {"/.env": "empty"}


def test_site_that_answers_everything():
    # Same size as the home page, whichever came first in the log.
    assert verdicts(line("/.env", size=9000), line("/", size=9000)) == {"/.env": "same page"}
    # No visit to the home page, but unrelated probes got the same size.
    assert set(verdicts(line("/.env"), line("/.git/config")).values()) == {"same page"}


def test_copies_of_one_file_are_still_sent():
    assert set(verdicts(line("/.env"), line("/.env.bak")).values()) == {"sent"}


def test_hosts_are_judged_apart():
    result = verdicts("a.example:443 " + line("/", size=312),
                      "b.example:443 " + line("/.env", size=312))
    assert result == {"/.env": "sent"}


def test_ignore():
    assert verdicts(line("/files/demo.sql"), ignore=["/files/demo.sql"]) == {}


# --- the command

def test_exit_codes(tmp_path, capsys):
    bad, good, junk = tmp_path / "bad.log.gz", tmp_path / "good.log", tmp_path / "junk.log"
    with gzip.open(bad, "wt") as f:
        f.write(line("/.env") + "\n")
    good.write_text(line("/.env", status=404) + "\n")
    junk.write_text("not a log\n")
    broken = tmp_path / "broken.gz"
    broken.write_bytes(bad.read_bytes()[:-12])

    assert main([str(bad)]) == 1
    assert "SENT  /.env" in capsys.readouterr().out
    assert main([str(good)]) == 0
    assert main([str(junk)]) == 3
    assert main([str(broken)]) == 3
    assert main([str(tmp_path / "missing.log")]) == 3


def test_log_text_cannot_control_the_terminal(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text(line("/%1b[2J/.env") + "\n")
    assert main([str(log)]) == 1
    assert "\x1b" not in capsys.readouterr().out
