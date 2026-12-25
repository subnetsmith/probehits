#!/bin/sh
# Starts real web servers in Docker with a forgotten .env, reads the logs they
# write, then adds the block lines probehits suggests and checks that they work.
# Needs docker, curl and an installed probehits.
set -eu

work=$(mktemp -d)
trap 'docker rm -f ph-web ph-front >/dev/null 2>&1 || true; docker network rm ph-net >/dev/null 2>&1 || true' EXIT
mkdir -p "$work/site/.well-known"
echo '<h1>hello</h1>' > "$work/site/index.html"
echo 'DB_PASSWORD=made-up' > "$work/site/.env"
echo 'ok' > "$work/site/.well-known/test"
chmod -R a+rX "$work"
docker network create ph-net >/dev/null

code() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1$2"; }
wait_for() {
    for _ in $(seq 30); do [ "$(code "$1" /)" = 200 ] && return; sleep 1; done
    docker logs ph-web; echo "server did not start"; exit 1
}
start() {  # config file, where it goes, where the site goes, image
    docker rm -f ph-web >/dev/null 2>&1 || true
    docker run -d --name ph-web --network ph-net -p 127.0.0.1:8090:80 \
        -v "$work/site:$3:ro" -v "$1:$2:ro" "$4" >/dev/null
    wait_for 8090
}
probe() { for path in /.env /db.sql /backup.zip; do code "$1" "$path"; echo " $path"; done; }
block() { python -c 'import sys, probehits; print(probehits.BLOCKS[sys.argv[1]][1])' "$1"; }
expect_env() {  # name of the log, words the report must have
    found=0; probehits "$1" > "$work/report" || found=$?
    cat "$work/report"
    [ "$found" = 1 ]
    [ "$(grep -c '^SENT' "$work/report")" = 1 ]
    grep -q '^SENT .*/\.env ' "$work/report"
    grep -q "2 refused" "$work/report"
    grep -q "$2" "$work/report"
}
check_blocked() {
    [ "$(code 8090 /.env)" = 404 ]
    [ "$(code 8090 /.well-known/test)" = 200 ]
    echo "== $1: block lines work"
}

echo "== Apache"
docker run --rm httpd:2.4 cat /usr/local/apache2/conf/httpd.conf > "$work/httpd.conf"
start "$work/httpd.conf" /usr/local/apache2/conf/httpd.conf /usr/local/apache2/htdocs httpd:2.4
probe 8090; docker logs ph-web > "$work/apache.log" 2>/dev/null
expect_env "$work/apache.log" RedirectMatch
block Apache >> "$work/httpd.conf"
start "$work/httpd.conf" /usr/local/apache2/conf/httpd.conf /usr/local/apache2/htdocs httpd:2.4
check_blocked Apache

echo "== nginx"
printf 'server {\nlisten 80;\nroot /site;\n}\n' > "$work/nginx.conf"
start "$work/nginx.conf" /etc/nginx/conf.d/default.conf /site nginx:stable
probe 8090; docker logs ph-web > "$work/nginx.log" 2>/dev/null
expect_env "$work/nginx.log" 'return 404;'
printf 'server {\nlisten 80;\nroot /site;\n%s\n}\n' "$(block nginx)" > "$work/nginx.conf"
start "$work/nginx.conf" /etc/nginx/conf.d/default.conf /site nginx:stable
check_blocked nginx

echo "== Caddy, with Traefik in front"
printf ':80 {\nlog\nroot * /site\nfile_server\n}\n' > "$work/Caddyfile"
start "$work/Caddyfile" /etc/caddy/Caddyfile /site caddy:2
cat > "$work/traefik.yml" <<END
http:
  routers: {all: {rule: "PathPrefix(\`/\`)", service: web}}
  services: {web: {loadBalancer: {servers: [{url: "http://ph-web:80"}]}}}
END
for format in common json; do
    docker rm -f ph-front >/dev/null 2>&1 || true
    docker run -d --name ph-front --network ph-net -p 127.0.0.1:8091:80 \
        -v "$work/traefik.yml:/t.yml:ro" traefik:v3 --providers.file.filename=/t.yml \
        --entrypoints.web.address=:80 --accesslog=true --accesslog.format=$format >/dev/null
    wait_for 8091
    probe 8091; sleep 1; docker logs ph-front > "$work/traefik-$format" 2>/dev/null
done
expect_env "$work/traefik-common" 'Read '
expect_env "$work/traefik-json" 'Traefik only passes'
docker restart ph-web >/dev/null; wait_for 8090  # a fresh start: only our probes from here
since=$(date -u +%Y-%m-%dT%H:%M:%SZ); sleep 1
probe 8090; docker logs --since "$since" ph-web > "$work/caddy.log" 2>&1
expect_env "$work/caddy.log" 'respond @hidden 404'
printf ':80 {\nlog\nroot * /site\nfile_server\n%s\n}\n' "$(block Caddy)" > "$work/Caddyfile"
start "$work/Caddyfile" /etc/caddy/Caddyfile /site caddy:2
check_blocked Caddy
echo "all good"
