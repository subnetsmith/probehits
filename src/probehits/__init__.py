"""probehits: find the probes for secret files that your web server answered.

Bots ask every public site for /.env, /.git/config, /backup.zip and so on, all
day. Almost all of them get a 404. This reads an access log and shows only the
ones where the server really sent the file.

The hard part is the sites that say "200 OK" to everything (most single-page
apps do), so a 200 alone proves nothing. See Log.verdict for how those are told
apart.
"""

import argparse
import gzip
import json
import re
import sys
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote

__version__ = "0.1.0"

MAX_LINE = 64 * 1024  # longer lines are junk, or an attempt to slow us down

# ---------------------------------------------------------------- log formats

# nginx "combined", Apache common/combined/vhost_combined, Traefik's text log.
# [^\[]* and the possessive ++ and *+ stop the regex from backtracking, so a
# hostile line cannot make it slow. \\. steps over the \" that Apache writes.
COMBINED_RE = re.compile(
    r'^(?:(?P<host>\S+):\d+ )?(?P<client>\S+) \S+ [^\[]*\[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>(?:[^"\\\s]|\\.)++)(?:[^"\\]|\\.)*+" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
)
# Nginx Proxy Manager, both its "proxy" and its "standard" format.
NPM_RE = re.compile(
    r'^\[(?P<time>[^\]]+)\] (?:\S+ \S+ )?(?P<status>\d{3}) - (?P<method>[A-Z]+) '
    r'\S+ (?P<host>\S+) "(?P<target>[^"]*)" \[Client (?P<client>[^\]]+)\] '
    r'\[Length (?P<size>\d+|-)\]'
)


@dataclass
class Request:
    client: str
    host: str
    time: object  # text, or a Unix time from Caddy; only parsed for hits
    method: str
    target: str  # path and query, as the client sent it
    status: int
    size: int


def parse_json(line):
    """Read one Caddy or Traefik JSON log line, or return None."""
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    inner = entry.get("request")
    if isinstance(inner, dict):  # Caddy
        # client_ip is the visitor when Caddy sits behind a trusted proxy.
        req = Request(inner.get("client_ip") or inner.get("remote_ip"),
                      inner.get("host"), entry.get("ts"), inner.get("method"),
                      inner.get("uri"), entry.get("status"), entry.get("size"))
    else:  # Traefik
        req = Request(entry.get("ClientHost"), entry.get("RequestHost"),
                      entry.get("StartUTC") or entry.get("time"),
                      entry.get("RequestMethod"), entry.get("RequestPath"),
                      entry.get("DownstreamStatus"), entry.get("DownstreamContentSize"))
    texts = (req.client, req.host, req.method, req.target)
    if not all(isinstance(t, str) for t in texts):
        return None
    if not (isinstance(req.status, int) and isinstance(req.size, int)):
        return None
    return req


def parse_line(line):
    """Return a Request, or None if the line is not a request we can read."""
    if len(line) > MAX_LINE:
        return None
    if line.startswith("{"):
        return parse_json(line)
    m = COMBINED_RE.match(line) or NPM_RE.match(line)
    if not m:
        return None
    size = 0 if m["size"] == "-" else int(m["size"])
    return Request(m["client"], m["host"] or "", m["time"], m["method"],
                   m["target"], int(m["status"]), size)


def parse_time(value):
    """Turn any of the logs' time formats into UTC, or None."""
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, timezone.utc)
        if "/" in value:
            return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


# ------------------------------------------------------------ what is a probe

# (kind, what it gives away, pattern). Matched on the lowercased, decoded path.
# First match wins, so the specific kinds come before the general ones.
# wp-config.php is left out on purpose: PHP runs it, so a 200 there is normal.
RULES = [(kind, why, re.compile(pattern)) for kind, why, pattern in [
    ("env file", "usually holds database passwords and API keys",
     r"/\.env(?!\.(example|sample|dist|template)$)([._-][\w.-]+)?$"),
    ("git folder", "the whole source code and its history can be rebuilt from it",
     r"/\.git/."),
    ("svn/hg folder", "the source code can be rebuilt from it",
     r"/\.(svn|hg)/."),
    ("key or login file", "holds a private key, token or password hash",
     r"/\.(ssh|aws|kube)/.|/\.docker/config\.json$|/id_(rsa|dsa|ecdsa|ed25519)$"
     r"|/\.(npmrc|netrc|pgpass|htpasswd|git-credentials)$|/(server|private|privkey)\.(key|pem)$"),
    ("database dump", "holds the site's data, often with user accounts",
     r"\.(sql|sqlite3?)(\.(gz|zip|bz2|xz))?$|/dump\.rdb$"),
    ("site backup", "a full copy of the site, with its config files",
     r"/(backup|www|site|html|public_html|wwwroot|web|db|database)[\w.-]*\.(zip|tar|tgz|rar|7z|tar\.\w+)$"),
    ("config copy", "a renamed config is sent as plain text instead of being run",
     r"\.(php|ya?ml|json|ini|conf|config|py)(~|\.(bak|old|orig|save|swp|txt|\d))$|/\.[^/]+\.sw[op]$"),
    ("app config", "often holds passwords and internal host names",
     r"/(docker-)?compose(\.[\w-]+)?\.ya?ml$|/config/(database|secrets)\.yml$"
     r"|/appsettings(\.\w+)?\.json$|/\.vscode/sftp\.json$|/web\.config$"),
    ("debug page", "shows settings, memory or live requests",
     r"/server-(status|info)$|/(php)?info\.php$|/_profiler(/|$)|/debug/pprof(/|$)"
     r"|/actuator/(env|heapdump|configprops|httpexchanges|threaddump)(/|$)"),
]]
TRAVERSAL_RE = re.compile(r"/etc/(passwd|shadow)|/proc/self/environ|/windows/win\.ini")
TRAVERSAL_WHY = "a system file was asked for through the site"


def clean_path(target):
    """Undo the tricks that make one path look like another.

    Decoded twice because %252e becomes %2e and then ".", a common way past
    simple filters.
    """
    path = unquote(unquote(target)).replace("\\", "/")
    return re.sub(r"/(\./)*/*", "/", path)


def classify(target):
    """Return (kind, why, path to show) for a probe, or None for anything else."""
    path = clean_path(target.split("?", 1)[0].split("#", 1)[0])
    for kind, why, pattern in RULES:
        if pattern.search(path.lower()):
            return kind, why, path
    # A traversal usually sits in the query, so this one looks at everything.
    whole = clean_path(target)
    if TRAVERSAL_RE.search(whole.lower()):
        return "system file", TRAVERSAL_WHY, whole
    return None


# ------------------------------------------------------------------- analysis

@dataclass
class Hit:
    """Every successful answer for one path on one host with one size."""
    host: str
    path: str
    kind: str
    why: str
    size: int
    count: int = 0
    clients: set = field(default_factory=set)
    times: list = field(default_factory=list)


class Log:
    def __init__(self, ignore=()):
        self.ignore = {clean_path(p) for p in ignore}
        self.requests = self.unread = self.probes = self.refused = 0
        self.hits = {}
        self.home_sizes = defaultdict(set)  # host -> body sizes of "/"
        self.kinds_by_size = defaultdict(set)  # (host, size) -> kinds of probe

    def add(self, line):
        req = parse_line(line)
        if req is None:
            self.unread += bool(line.strip())
            return
        self.requests += 1
        # HEAD never carries a body, so it can neither leak nor tell us a size.
        sent = req.status in (200, 206) and req.method != "HEAD"
        host = req.host.lower()
        if sent and req.target.split("?", 1)[0] in ("/", "/index.html"):
            self.home_sizes[host].add(req.size)
        probe = classify(req.target)
        if probe is None or probe[2] in self.ignore:
            return
        self.probes += 1
        if not sent:
            self.refused += 1
            return
        kind, why, path = probe
        self.kinds_by_size[host, req.size].add(kind)
        hit = self.hits.setdefault((host, path, req.size),
                                   Hit(host, path, kind, why, req.size))
        hit.count += 1
        hit.clients.add(req.client)
        when = parse_time(req.time)
        if when:
            hit.times.append(when)

    def verdict(self, hit):
        """Say whether a 200 really was the file: "sent", "empty" or "same page".

        A site that answers every path sends the same page each time, so the
        size gives it away: it equals the home page's size, or two probes for
        unrelated things (say .env and a database dump) got the same size. Two
        probes of the same kind do not count, because .env and .env.bak can
        really be copies of each other.
        """
        if hit.size == 0:
            return "empty"
        if hit.size in self.home_sizes[hit.host]:
            return "same page"
        if len(self.kinds_by_size[hit.host, hit.size]) > 1:
            return "same page"
        return "sent"


# --------------------------------------------------------------------- output

def safe(text):
    """Log text comes from attackers: no control or escape codes on the terminal."""
    text = "".join(c if " " <= c <= "~" else "?" for c in text)
    return text if len(text) <= 120 else text[:117] + "..."


def plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def report(log, show_all):
    by_verdict = defaultdict(list)
    for hit in log.hits.values():
        by_verdict[log.verdict(hit)].append(hit)
    sent = sorted(by_verdict["sent"], key=lambda h: (h.host, h.path, h.size))

    print(f"Read {plural(log.requests, 'request')}, {plural(log.probes, 'probe')} for secret files")
    if log.unread:
        print(f"Skipped {plural(log.unread, 'line')} that did not look like a request")
    for hit in sent:
        clients = sorted(hit.clients)
        more = f" and {len(clients) - 3} more" if len(clients) > 3 else ""
        print(f"\nSENT  {safe(hit.host + hit.path)}  ({hit.kind})")
        print(f"  {plural(hit.size, 'byte')}, {plural(hit.count, 'time')}, "
              f"to {safe(', '.join(clients[:3]))}{more}")
        if hit.times:
            first, last = (f"{t:%Y-%m-%d %H:%M} UTC" for t in (min(hit.times), max(hit.times)))
            print(f"  {first}" if first == last else f"  first {first}, last {last}")
        print(f"  {hit.why}")

    print()
    if sent:
        print("Treat every password and key in these files as known: change them, then block the path.")
    else:
        print("No secret file was sent.")
    same = sum(h.count for h in by_verdict["same page"])
    empty = sum(h.count for h in by_verdict["empty"])
    print(f"Not counted: {log.refused} refused, {same} got the site's normal page, {empty} got an empty answer")
    if show_all:
        for verdict in ("same page", "empty"):
            for hit in sorted(by_verdict[verdict], key=lambda h: (h.host, h.path)):
                print(f"  {verdict:<9}  {hit.size:>7} bytes  {safe(hit.host + hit.path)}")
    return bool(sent)


def open_log(path):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="probehits",
        description="Show which probes for secret files (.env, .git, backups) your web server really answered.")
    parser.add_argument("logs", nargs="+", metavar="LOG",
                        help="access log, plain or .gz, or - for standard input")
    parser.add_argument("--ignore", action="append", default=[], metavar="PATH",
                        help="a path you publish on purpose, e.g. /files/demo.sql (repeatable)")
    parser.add_argument("--all", action="store_true",
                        help="also list the 200 answers that were not counted")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    log = Log(args.ignore)
    for path in args.logs:
        try:
            with open_log(path) as lines:
                for line in lines:
                    log.add(line)
        except (OSError, EOFError, zlib.error) as err:
            print(f"probehits: cannot read {path}: {err}", file=sys.stderr)
            return 3
    if not log.requests:
        print("probehits: no requests found. Is this an nginx, Apache, Caddy or Traefik access log?",
              file=sys.stderr)
        return 3
    return 1 if report(log, args.all) else 0


if __name__ == "__main__":
    sys.exit(main())
