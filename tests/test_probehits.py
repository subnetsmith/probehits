import gzip
import io
import json
import sys
import time

import pytest

from probehits import Log, classify, log_name, main, parse_line, parse_time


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
    for part in ("/backup.", "backup.", "_backup", "db.1", "/.env.a"):
        classify("/www" + part * (60000 // len(part)))
    assert time.perf_counter() - start < 1


def test_ipv6_client_is_not_a_host():
    req = parse_line(line("/.env", client="2001:db8::15"))
    assert (req.client, req.host) == ("2001:db8::15", "")
    req = parse_line("example.com:443 " + line("/.env", client="2001:db8::15"))
    assert (req.client, req.host) == ("2001:db8::15", "example.com")


def test_absurd_size_is_skipped():
    assert parse_line(line("/.env", size="9" * 5000)) is None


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
    ("/actuator/heapdump", "actuator"),
    ("/view?file=..%2f..%2fetc%2fpasswd", "system file in a query"),
    ("/static/..%2f..%2fetc%2fpasswd", "system file"),
    ("/.git/", "git folder"),
    ("/.env~", "env file"),
    ("/wp-config.php_old", "config copy"),
    ("/wp-config.txt", "config copy"),
    ("/wp-content/debug.log", "log file"),
    ("/shop-backup.zip", "site backup"),
    ("/www.tar.gz", "site backup"),
    ("/site_2026-12-01.zip", "site backup"),
    ("/server-status?auto", "server status"),
])
def test_probes(target, kind):
    assert classify(target)[0] == kind


@pytest.mark.parametrize("target", [
    "/", "/index.html", "/.env.example", "/.well-known/security.txt", "/team/repo.git/HEAD",
    "/environment", "/app.js", "/downloads/setup.zip", "/?next=/.env", "/robots.txt", "/wp-config.php",
    "/dl/webpack-5.1.tar.gz", "/dl/dbeaver-ce.tar.gz", "/website-templates.zip", "/.github/logo.png",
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


def test_config_and_its_copy_are_still_sent():
    assert set(verdicts(line("/docker-compose.yml"), line("/docker-compose.yml.bak")).values()) == {"sent"}


def test_system_file_sent_by_the_home_page():
    # The probe's own answer must not be taken for the home page's normal size.
    probe = "/?page=../../etc/passwd"
    assert verdicts(line("/", size=900), line(probe, size=1800)) == {probe: "check"}
    assert verdicts(line("/", size=900), line(probe, size=900)) == {probe: "same page"}


def test_site_that_writes_the_path_into_its_page():
    probes = [line("/.env", size=5012), line("/db.sql", size=5016), line("/.git/config", size=5020)]
    assert set(verdicts(*probes).values()) == {"check"}
    # One refusal shows the site can say no, so the others were real.
    assert set(verdicts(*probes, line("/backup.zip", status=404)).values()) == {"sent"}


def test_own_monitoring_is_not_a_leak():
    own, visitor = line("/server-status?auto", client="127.0.0.1"), line("/", size=900)
    assert verdicts(own, visitor) == {"/server-status": "local"}
    # Only 127.0.0.1 in the whole log: a proxy hides the visitors.
    assert verdicts(own) == {"/server-status": "sent"}
    assert verdicts(own, visitor, line("/server-status?auto")) == {"/server-status": "sent"}


def test_logs_without_host_names_are_judged_apart():
    log = Log()
    log.add(line("/", size=312), "a.access.log")
    log.add(line("/.env", size=312), "b.access.log")
    assert [log.verdict(hit) for hit in log.hits.values()] == ["sent"]


@pytest.mark.parametrize("path", ["x/access.log", "x/access.log.1", "x/access.log.12.gz",
                                  "x/access.log-20261208", "x/access.log-20261208.gz"])
def test_rotated_logs_are_one_log(path):
    assert log_name(path) == "x/access.log"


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
    broken.write_bytes(bad.read_bytes()[:12])

    assert main([str(bad)]) == 1
    assert "SENT  /.env" in capsys.readouterr().out
    assert main([str(good)]) == 0
    assert main([str(junk)]) == 3
    assert main([str(broken)]) == 3
    assert main([str(tmp_path / "missing.log")]) == 3
    # One bad file does not stop the others from being read, or pass as clean.
    assert main([str(tmp_path / "missing.log"), str(bad)]) == 1
    assert main([str(tmp_path / "missing.log"), str(good)]) == 3


def test_log_text_cannot_control_the_terminal(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text(line("/%1b[2J/.env") + "\n")
    assert main([str(log)]) == 1
    assert "\x1b" not in capsys.readouterr().out


def test_no_arguments_reads_the_logs_here(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("probehits.LOG_PLACES", ["*access*log*"])
    assert main([]) == 3
    assert "no access log found" in capsys.readouterr().err
    (tmp_path / "access.log").write_text(line("/", size=9000) + "\n")
    (tmp_path / "access.log.1").write_text(line("/.env") + "\n")
    assert main([]) == 1
    out = capsys.readouterr()
    assert "Reading access.log (2 files)" in out.err
    assert "SENT  /.env" in out.out and "in access.log" in out.out


@pytest.mark.parametrize("name,expected", [
    ("nginx-access.log", "return 404;"), ("apache-access.log", "RedirectMatch")])
def test_block_advice_fits_the_server(tmp_path, capsys, name, expected):
    log = tmp_path / name
    log.write_text(line("/.env") + "\n")
    main([str(log)])
    out = capsys.readouterr().out
    assert expected in out and out.count("404") == 1


def test_json(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text(line("/.env") + "\n" + line("/db.sql", size=0) + "\n")
    assert main(["--json", str(log)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert [(a["verdict"], a["path"]) for a in data["answers"]] == [("sent", "/.env"), ("empty", "/db.sql")]
    assert data["answers"][0]["first"] == "2026-12-08T03:14:07+00:00"
    assert data["answers"][0]["fix"]


def test_stdin_with_bytes_that_are_not_text(tmp_path, monkeypatch, capsys):
    log = tmp_path / "a.log"
    log.write_bytes(line("/.env").encode() + b"\x81\xff\n")
    with open(log) as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        assert main(["-"]) == 1


def test_colour_only_on_a_terminal(tmp_path, monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True
    log = tmp_path / "a.log"
    log.write_text(line("/.env") + "\n")
    monkeypatch.delenv("NO_COLOR", raising=False)
    for stream, expected in ((Terminal(), True), (io.StringIO(), False)):
        monkeypatch.setattr(sys, "stdout", stream)
        main([str(log)])
        assert ("\x1b[" in stream.getvalue()) is expected
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(sys, "stdout", Terminal())
    main([str(log)])
    assert "\x1b[" not in sys.stdout.getvalue()
