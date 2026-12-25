"""probehits: find the probes for secret files that your web server answered.

Bots ask every public site for /.env, /.git/config, /backup.zip and so on, all
day. Almost all of them get a 404. This reads an access log and shows only the
ones where the server really sent the file.

The hard part is the sites that say "200 OK" to everything (most single-page
apps do), so a 200 alone proves nothing. See Log.verdict for how those are told
apart.
"""

import argparse
import glob
import gzip
import json
import os
import re
import sys
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote

__version__ = "0.2.0"

MAX_LINE = 64 * 1024  # longer lines are junk, or an attempt to slow us down

# ---------------------------------------------------------------- log formats

# nginx "combined", Apache common/combined/vhost_combined, Traefik's text log.
# [^\[]* and the possessive ++ and *+ stop the regex from backtracking, so a
# hostile line cannot make it slow. \\. steps over the \" that Apache writes.
# A host has no ":" in it; without that rule an IPv6 client is read as host:port.
COMBINED_RE = re.compile(
    r'^(?:(?P<host>[^\s:]+):\d+ )?(?P<client>\S+) \S+ [^\[]*\[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>(?:[^"\\\s]|\\.)++)(?:[^"\\]|\\.)*+" '
    r'(?P<status>\d{3}) (?P<size>\d{1,18}(?!\d)|-)'
)
# Nginx Proxy Manager, both its "proxy" and its "standard" format.
NPM_RE = re.compile(
    r'^\[(?P<time>[^\]]+)\] (?:\S+ \S+ )?(?P<status>\d{3}) - (?P<method>[A-Z]+) '
    r'\S+ (?P<host>\S+) "(?P<target>[^"]*)" \[Client (?P<client>[^\]]+)\] '
    r'\[Length (?P<size>\d{1,18}|-)\]'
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
    server: str = ""  # only when the format gives it away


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
                      inner.get("uri"), entry.get("status"), entry.get("size"), "Caddy")
    else:  # Traefik
        req = Request(entry.get("ClientHost"), entry.get("RequestHost"),
                      entry.get("StartUTC") or entry.get("time"),
                      entry.get("RequestMethod"), entry.get("RequestPath"),
                      entry.get("DownstreamStatus"), entry.get("DownstreamContentSize"),
                      "Traefik")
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
    # Of the text formats, only Apache's vhost_combined starts with host:port.
    server = "Nginx Proxy Manager" if m.re is NPM_RE else "Apache" if m["host"] else ""
    size = 0 if m["size"] == "-" else int(m["size"])
    return Request(m["client"], m["host"] or "", m["time"], m["method"],
                   m["target"], int(m["status"]), size, server)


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

# (kind, what it gives away, what to do, pattern). Matched on the lowercased,
# decoded path. First match wins, so the specific kinds come before the general
# ones. wp-config.php is left out on purpose: PHP runs it, so a 200 is normal.
RULES = [(kind, why, fix, re.compile(pattern)) for kind, why, fix, pattern in [
    ("env file", "usually holds database passwords and API keys",
     "move it out of the web root, then change every password and key in it",
     r"/\.env(?!\.(example|sample|dist|template)$)(rc|\d+|~|[._-][\w.~-]+)?$"),
    ("git folder", "the whole source code and its history can be rebuilt from it",
     "delete .git from the web root (copy the site with rsync --exclude=.git), "
     "then change any password that was ever committed",
     r"/\.git/"),
    ("svn/hg folder", "the source code can be rebuilt from it",
     "delete the folder from the web root, then change any password in the code",
     r"/\.(svn|hg)/"),
    ("key or login file", "holds a private key, token or password hash",
     "move it out of the web root and replace the key, token or password",
     r"/\.(ssh|aws|kube)/.|/\.docker/config\.json$|/id_(rsa|dsa|ecdsa|ed25519)$"
     r"|/\.(npmrc|netrc|pgpass|htpasswd|git-credentials)$|/(server|private|privkey|key)\.(key|pem)$"),
    ("database dump", "holds the site's data, often with user accounts",
     "delete it from the web root, then change the passwords of the accounts in it",
     r"\.(sql|sqlite3?)(\.(gz|zip|bz2|xz))?$|/dump\.rdb$"),
    # Only names that say "the whole site": webpack-5.1.tar.gz is a normal download.
    ("site backup", "a full copy of the site, with its config files",
     "delete it from the web root, then change the passwords in the config files inside",
     r"(/(backup[\w.-]*|(www|site|website|html|public_html|wwwroot|web|db|database)"
     r"([\d._-]|backup|bak|old|copy|full|latest)*)|[._-](backup|bak))\.(zip|tar|tgz|rar|7z|tar\.\w+)$"),
    ("config copy", "a renamed config is sent as plain text instead of being run",
     "delete the copy, then change the passwords in it",
     r"\.(php|ya?ml|json|ini|conf|config|py)(~|\.(bak|old|orig|save|swp|txt|\d))$|/\.[^/]+\.sw[op]$"
     r"|/wp-config\.(txt|old|bak|save)$|/wp-config\.php[\w.~-]+$"),
    ("app settings", "often holds connection strings; a Blazor WebAssembly app sends it on purpose",
     "if this is Blazor, keep secrets out of it and use --ignore; "
     "if not, move it out of the web root and change the passwords in it",
     r"/appsettings(\.\w+)?\.json$"),
    ("app config", "often holds passwords and internal host names",
     "move it out of the web root, then change the passwords in it",
     r"/(docker-)?compose(\.[\w-]+)?\.ya?ml$|/config/(database|secrets)\.yml$"
     r"|/\.vscode/sftp\.json$|/web\.config$"),
    ("log file", "shows errors, file paths and sometimes passwords or session ids",
     "move it out of the web root (WordPress: set WP_DEBUG_LOG to a path outside it)",
     r"/wp-content/debug\.log$|/storage/logs/laravel\.log$|/(error|debug)[._]log$"),
    ("phpinfo page", "shows PHP's settings and environment variables, which can include passwords",
     "delete the file, then change any password it showed",
     r"/(php)?info\.php$"),
    ("server status", "shows who is visiting and which pages they open",
     "allow only this machine (Apache: Require local, nginx: allow 127.0.0.1; deny all;)",
     r"/server-(status|info)$"),
    ("debug page", "shows settings, memory or live requests",
     "turn debug mode off on the public site, or allow only your own addresses",
     r"/_profiler(/|$)|/debug/pprof(/|$)"),
    ("actuator", "shows a Spring app's settings, memory or live requests",
     "set management.endpoints.web.exposure.include=health, then change the app's passwords",
     r"/actuator/(env|heapdump|configprops|httpexchanges|threaddump)(/|$)"),
]]
TRAVERSAL_RE = re.compile(r"/etc/(passwd|shadow)|/proc/self/environ|/windows/win\.ini")
TRAVERSAL_FIX = "update or switch off the app that answered: it can be made to read any file"
QUERY_FIX = ("open the address yourself: if you see lines like root:x:0:0, "
             "switch the app off until it is updated")

# Monitoring tools on the same machine read these all day, which is fine.
MONITORED = {"server status", "debug page", "actuator"}

# What to write to block every path with a hidden file or folder in it.
# .well-known stays open because certificate renewal needs it.
NGINX_BLOCK = r"location ~ /\.(?!well-known) { return 404; }"
BLOCKS = {
    "nginx": ("in each server block, above the other location ~ lines", NGINX_BLOCK),
    "Nginx Proxy Manager": ("in the proxy host's custom configuration (Advanced)", NGINX_BLOCK),
    "Apache": ("in the site's config", r'RedirectMatch 404 "/\.(?!well-known)"'),
    "Caddy": ("in the site block",
              "@hidden {\n    path */.*\n    not path /.well-known/*\n}\nrespond @hidden 404"),
    "Traefik": ("Traefik only passes requests on", "block it on the web server behind it"),
}


def clean_path(target):
    """Undo the tricks that make one path look like another.

    Decoded twice because %252e becomes %2e and then ".", a common way past
    simple filters.
    """
    path = unquote(unquote(target)).replace("\\", "/")
    return re.sub(r"/(\./)*/*", "/", path)


def classify(target):
    """Return (kind, why, fix, path to show) for a probe, or None for anything else."""
    path = clean_path(target.split("?", 1)[0].split("#", 1)[0])
    for kind, why, fix, pattern in RULES:
        if pattern.search(path.lower()):
            return kind, why, fix, path
    if TRAVERSAL_RE.search(path.lower()):
        return "system file", "a file from outside the site was sent", TRAVERSAL_FIX, path
    whole = clean_path(target)
    if TRAVERSAL_RE.search(whole.lower()):
        return ("system file in a query", "most pages ignore this and answer as usual, "
                "but a broken one sends the file", QUERY_FIX, whole)
    return None


# ------------------------------------------------------------------- analysis

@dataclass
class Hit:
    """Every successful answer for one path on one site with one size."""
    host: str
    log: str  # the log file, when its lines do not name the host
    path: str
    kind: str
    why: str
    fix: str
    size: int
    count: int = 0
    clients: set = field(default_factory=set)
    times: list = field(default_factory=list)

    @property
    def site(self):
        return self.host, self.log


def is_loopback(client):
    return client.startswith("127.") or client in ("::1", "::ffff:127.0.0.1")


class Log:
    def __init__(self, ignore=()):
        self.ignore = {clean_path(p) for p in ignore}
        self.requests = self.unread = self.probes = self.refused = self.head = 0
        self.hits = {}
        self.home_sizes = defaultdict(set)  # site -> body sizes of "/"
        self.kinds_by_size = defaultdict(set)  # (site, size) -> kinds of probe
        self.kinds = defaultdict(set)  # site -> kinds of probe that got a 200
        self.refusing = set()  # sites that said no to at least one probe
        self.servers = set()
        self.clients = set()  # the first two are enough to spot a hidden proxy
        self.has_visitors = False  # anyone from another machine

    def add(self, line, source=""):
        """Read one line. source names the log file: many servers keep one per site."""
        req = parse_line(line)
        if req is None:
            self.unread += bool(line.strip())
            return
        self.requests += 1
        if len(self.clients) < 2:
            self.clients.add(req.client)
        self.has_visitors = self.has_visitors or not is_loopback(req.client)
        server = req.server or guess_server(source)
        if server:
            self.servers.add(server)
        host = req.host.lower()
        site = (host, "" if host else source)

        # HEAD never carries a body, so it can neither leak nor tell us a size.
        ok = req.status in (200, 206)
        sent = ok and req.method != "HEAD"
        probe = classify(req.target)
        # "/?page=../../etc/passwd" is not a normal visit to the home page.
        if sent and probe is None and req.target.split("?", 1)[0] in ("/", "/index.html"):
            self.home_sizes[site].add(req.size)
        if probe is None or probe[3] in self.ignore:
            return
        self.probes += 1
        if not ok:
            self.refused += 1
            self.refusing.add(site)
            return
        if not sent:
            self.head += 1
            return
        kind, why, fix, path = probe
        # compose.yml and compose.yml.bak can be copies, so they count as one kind.
        family = "app config" if kind in ("config copy", "app settings") else kind
        self.kinds_by_size[site, req.size].add(family)
        if req.size:
            self.kinds[site].add(family)
        hit = self.hits.setdefault((site, path, req.size),
                                   Hit(*site, path, kind, why, fix, req.size))
        hit.count += 1
        hit.clients.add(req.client)
        when = parse_time(req.time)
        if when:
            hit.times.append(when)

    def verdict(self, hit):
        """Say whether a 200 really was the file.

        "sent" or "check" are shown; "empty", "same page" and "local" are not.

        A site that answers every path sends the same page each time, so the
        size gives it away: it equals the home page's size, or two probes for
        unrelated things (say .env and a database dump) got the same size. Two
        probes of the same kind do not count, because .env and .env.bak can
        really be copies of each other.

        Some of those sites write the path into the page, so every size is
        different. Then the clue is that the site never refused a probe. That is
        weaker, so it only turns "sent" into "check".
        """
        if hit.size == 0:
            return "empty"
        # If nobody else is in the log, 127.0.0.1 is probably a proxy instead.
        if hit.kind in MONITORED and self.has_visitors and all(map(is_loopback, hit.clients)):
            return "local"
        if hit.size in self.home_sizes[hit.site]:
            return "same page"
        if len(self.kinds_by_size[hit.site, hit.size]) > 1:
            return "same page"
        if hit.kind == "system file in a query":
            return "check"
        if hit.site not in self.refusing and len(self.kinds[hit.site]) >= 3:
            return "check"
        return "sent"

    def by_verdict(self):
        groups = defaultdict(list)
        for hit in sorted(self.hits.values(), key=lambda h: (h.site, h.path, h.size)):
            groups[self.verdict(hit)].append(hit)
        return groups


# ---------------------------------------------------------- finding the logs

LOG_PLACES = [
    "*access*log*", "data/logs/*access.log*",  # here, or beside Nginx Proxy Manager's compose file
    "/var/log/nginx/*access*log*", "/var/log/apache2/*access*log*", "/var/log/httpd/*access*log*",
    "/var/log/caddy/*.log*", "/var/log/traefik/*access*log*",
    "/data/logs/*access.log*", "/config/log/nginx/*access*log*",  # inside NPM and SWAG containers
    "/opt/homebrew/var/log/nginx/*access*log*", "/usr/local/var/log/nginx/*access*log*",
    "C:/nginx/logs/*access*log*", "C:/xampp/apache/logs/*access*log*",
]


def find_logs():
    """Return (logs, folders we are not allowed to look in)."""
    logs, closed = {}, []
    for place in LOG_PLACES:
        folder = os.path.dirname(place)
        if folder and os.path.isdir(folder) and not os.access(folder, os.R_OK | os.X_OK):
            closed.append(folder)
        for path in sorted(glob.glob(place)):
            if os.path.isfile(path) and not path.endswith((".xz", ".bz2", ".zst")):
                logs.setdefault(os.path.realpath(path), path)
    return list(logs.values()), closed


def log_name(path):
    """The name a log had before it was rotated, so that all its parts count as one site."""
    return re.sub(r"(\.\d+|-\d{8})?(\.gz)?$", "", path)


def guess_server(source):
    """nginx and Apache write the same format, so only the folder tells them apart."""
    source = source.lower()
    if "nginx" in source:
        return "nginx"
    return "Apache" if "apache" in source or "httpd" in source else ""


# --------------------------------------------------------------------- output

def safe(text):
    """Log text comes from attackers: no control or escape codes on the terminal."""
    text = "".join(c if " " <= c <= "~" else "?" for c in text)
    return text if len(text) <= 120 else text[:117] + "..."


def plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def use_colour(stream):
    # Only for a person at a terminal; https://no-color.org asks tools to respect NO_COLOR.
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # fixed empty command: switches on ANSI colours in the Windows console
    return True


def print_block_advice(servers):
    """Print the config lines that stop hidden files from being sent at all."""
    names = sorted(servers) or ["nginx", "Apache"]  # one format, so it could be either
    print("\nTo block every hidden file and folder:")
    for name in names:
        where, lines = BLOCKS[name]
        print(f"  {name}, {where}:")
        for text in lines.split("\n"):
            print(f"    {text}")


def report(log, show_all, colour=False):
    groups = log.by_verdict()
    shown = groups["sent"] + groups["check"]

    print(f"Read {plural(log.requests, 'request')}, {plural(log.probes, 'probe')} for secret files")
    if log.unread:
        print(f"Skipped {plural(log.unread, 'line')} that did not look like a request")
    if len(log.clients) == 1 and log.requests >= 10:
        print(f"Every request is from {safe(min(log.clients))}. If that is your proxy, "
              "this log does not show who the real visitors were")
    for hit in shown:
        word, code = ("SENT ", "1;31") if hit in groups["sent"] else ("CHECK", "1;33")
        if colour:
            word = f"\x1b[{code}m{word}\x1b[0m"
        clients = sorted(hit.clients)
        more = f" and {len(clients) - 3} more" if len(clients) > 3 else ""
        print(f"\n{word} {safe(hit.host + hit.path)}  ({hit.kind})")
        if hit.log:
            print(f"  in {safe(hit.log)}")
        print(f"  {plural(hit.size, 'byte')}, {plural(hit.count, 'time')}, "
              f"to {safe(', '.join(clients[:3]))}{more}")
        if hit.times:
            first, last = (f"{t:%Y-%m-%d %H:%M} UTC" for t in (min(hit.times), max(hit.times)))
            print(f"  {first}" if first == last else f"  first {first}, last {last}")
        print(f"  {hit.why}")
        print(f"  fix: {hit.fix}")

    if any("/." in hit.path and hit.kind != "system file in a query" for hit in shown):
        print_block_advice(log.servers)
    print()
    if groups["check"]:
        print("CHECK means the log alone cannot tell: open the address and see if it is the real file.")
    if not shown:
        print("No secret file was sent.")
    same, empty, local = (sum(h.count for h in groups[v]) for v in ("same page", "empty", "local"))
    print(f"Not counted: {log.refused} refused, {same} got the site's normal page, "
          f"{empty} got an empty answer")
    if log.head:
        print(f"Also {log.head} HEAD: the bot only asked if the file is there, and the server said yes")
    if local:
        print(f"Also {local} to status pages from this machine itself")
    if show_all:
        for verdict in ("same page", "empty", "local"):
            for hit in groups[verdict]:
                print(f"  {verdict:<9}  {hit.size:>7} bytes  {safe(hit.host + hit.path)}")


def print_json(log):
    groups = log.by_verdict()
    print(json.dumps({
        "requests": log.requests, "skipped_lines": log.unread,
        "probes": log.probes, "refused": log.refused, "head_only": log.head,
        "answers": [{
            "verdict": verdict, "host": hit.host, "log": hit.log, "path": hit.path,
            "kind": hit.kind, "bytes": hit.size, "count": hit.count,
            "clients": sorted(hit.clients),
            "first": min(hit.times).isoformat() if hit.times else None,
            "last": max(hit.times).isoformat() if hit.times else None,
            "why": hit.why, "fix": hit.fix,
        } for verdict in ("sent", "check", "same page", "empty", "local") for hit in groups[verdict]],
    }, indent=2))


def open_log(path):
    if path == "-":
        # Not sys.stdin itself: that stops with an error on bytes that are not text.
        return open(sys.stdin.fileno(), encoding="utf-8", errors="replace", closefd=False)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def complain(text):
    print(f"probehits: {text}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="probehits",
        description="Show which probes for secret files (.env, .git, backups) your web server really answered.")
    parser.add_argument("logs", nargs="*", metavar="LOG",
                        help="access log, plain or .gz, or - for standard input; with none, "
                             "looks in this folder and where nginx, Apache, Caddy and Traefik keep them")
    parser.add_argument("--ignore", action="append", default=[], metavar="PATH",
                        help="a path you publish on purpose, e.g. /files/demo.sql (repeatable)")
    parser.add_argument("--all", action="store_true",
                        help="also list the 200 answers that were not counted")
    parser.add_argument("--json", action="store_true", help="print every answer as JSON, for scripts")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    paths, failed = args.logs, False
    if not paths:
        paths, closed = find_logs()
        for folder in closed:
            complain(f"not allowed to look in {folder}, try with sudo")
            failed = True
        if not paths:
            complain("no access log found here or in the usual places. "
                     "Give it one: probehits /path/to/access.log")
            return 3
        for name in sorted(set(map(log_name, paths))):
            parts = sum(log_name(p) == name for p in paths)
            # On stderr, so that --json stays clean.
            print(f"Reading {name}" + (f" ({parts} files)" if parts > 1 else ""), file=sys.stderr)

    log = Log(args.ignore)
    for path in paths:
        source = "" if path == "-" else log_name(path)
        try:
            with open_log(path) as lines:
                for line in lines:
                    log.add(line, source)
        except (OSError, EOFError, zlib.error) as err:
            hint = ", try with sudo" if isinstance(err, PermissionError) and os.name != "nt" else ""
            complain(f"cannot read all of {path}: {err}{hint}")
            failed = True  # keep going: the other logs may hold the one that matters
    if not log.requests:
        complain("no requests found. Is this an nginx, Apache, Caddy or Traefik access log?")
        return 3
    if args.json:
        print_json(log)
    else:
        report(log, args.all, use_colour(sys.stdout))
    groups = log.by_verdict()
    if groups["sent"] or groups["check"]:
        return 1
    return 3 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
