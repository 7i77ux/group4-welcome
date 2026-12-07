#!/bin/sh
# welcome only. Port 80 of the welcome page: only a redirect to HTTPS.
# Session 2 (2026-11-10) asks the page "publicly accessible at any time through http://welcome.groupX.umons"; since
# 2026-12-06 port 80 was closed (no forward on pfSense). Here nginx on port 80 only answers 301 -> https://welcome.group4.umons/...
# so http:// works and nothing (pages, registration form, passwords) is served in clear text.
#   1. state: nginx sites listening on 80, what http://.../register/ and https:// answer on welcome
#   2. [y/N], copy first in /root/fixes-backup-<date>-http80: the port-80 site becomes only "return 301 https://...";
#      nginx -t, reload, check of 80 (301 to https, waiting up to 10 s for the reload) and 443 (200); put back as it was
#      if a check fails, with the server blocks nginx really loads (nginx -T) to see who answers on 80
#   3. printed: the pfSense port forward 80 -> 10.4.2.11 to add by hand, and the check from test-2
# (The previous content of this script, the day report and the bcrypt and Thunderbird fixes, is in the git history
#  before this commit; the Thunderbird fix is also fixes/tb_login.sh.)
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/today_welcome.sh && sudo sh today_welcome.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
sec() { printf '\n-- %s\n' "$1"; }
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
echo "== welcome, port 80 -> HTTPS - $(hostname) - $(date '+%F %T')"
sec "port 80: only a redirect to HTTPS (session 2: page 'publicly accessible at any time through http://welcome.groupX.umons')"
echo "   Why: http://welcome.group4.umons must answer, but nothing must be served in clear text: port 80 only answers"
echo "   301 -> https://welcome.group4.umons/... (pages, registration form and passwords stay on HTTPS)."
NGE=/etc/nginx/sites-enabled; NGA=/etc/nginx/sites-available
P80='^[^#]*listen[[:space:]]+([^;[:space:]]*:)?80([[:space:];]|$)'
P443='^[^#]*listen[[:space:]]+([^;[:space:]]*:)?443([[:space:];]|$)'
r80() { curl -s -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' -H 'Host: welcome.group4.umons' http://127.0.0.1/register/ 2>/dev/null; }
r443() { curl -sk -o /dev/null -m 10 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/ 2>/dev/null; }
# every server block nginx really loads (nginx -T): file, listen, server_name, return
ngsum() { nginx -T 2>/dev/null | awk '/^# configuration file /{f=$4; sub(/:$/,"",f)} /^[[:space:]]*(listen|server_name|return)[[:space:]]/{l=$0; sub(/^[[:space:]]+/,"",l); print "     " f ": " l}' | cut -c1-150; }
L80=$(grep -lsE "$P80" "$NGE"/* /etc/nginx/conf.d/*.conf 2>/dev/null)
n80=$(printf '%s\n' "$L80" | grep -c .)
echo "   nginx sites on port 80: $(echo ${L80:-none}); on welcome now: http://.../register/ -> $(r80); https -> $(r443)"
echo "   server blocks loaded by nginx (nginx -T):"; ngsum
if ! command -v nginx >/dev/null 2>&1; then
    echo "   RESULT: nginx not found, skipped"
elif [ "$n80" -gt 1 ]; then
    echo "   RESULT: more than one site on port 80 ($(echo $L80)): change it by hand, nothing changed"
elif [ "$n80" = 1 ] && grep -qE "$P443" "$L80"; then
    echo "   RESULT: $L80 also serves 443: change it by hand, nothing changed"
elif [ "$n80" = 1 ] && grep -qE '^[^#]*return[[:space:]]+30[18][[:space:]]+https://' "$L80" && ! grep -qE '^[^#]*(root|location|proxy_pass|fastcgi_pass)[[:space:]]' "$L80"; then
    echo "   RESULT: nothing to do (port 80 only redirects to HTTPS: $L80)"
else
    if [ "$n80" = 1 ]; then TF=$(readlink -f "$L80"); LN=; else TF=$NGA/welcome-http; LN=$NGE/welcome-http; fi
    echo "   new content of $TF:"
    NEW80=$(cat <<'EOF'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name welcome.group4.umons;
    server_tokens off;
    return 301 https://welcome.group4.umons$request_uri;
}
EOF
)
    echo "$NEW80" | sed 's/^/     | /'
    B8=/root/fixes-backup-$(date +%F_%H%M%S)-http80
    if ask "Make port 80 only a redirect to HTTPS (copy first in $B8)?"; then
        mkdir -p "$B8" && chmod 700 "$B8" || exit 1
        [ -f "$TF" ] && cp -a "$TF" "$B8/"
        printf '%s\n' "$NEW80" > "$TF"
        [ -n "$LN" ] && ln -sf "$TF" "$LN"
        put_back() {
            if [ -f "$B8/$(basename "$TF")" ]; then cp -a "$B8/$(basename "$TF")" "$TF"; else rm -f "$TF"; fi
            [ -n "$LN" ] && rm -f "$LN"
        }
        if ! nginx -t >/dev/null 2>&1; then
            put_back; echo "   RESULT: FAILED (nginx -t refused the new file): put back as it was, nginx not reloaded"
        else
            systemctl reload nginx
            # the reload is asynchronous: wait up to 10 s for the new workers
            i=0; while [ $i -lt 10 ]; do sleep 1; a=$(r80); [ "$a" = "301 https://welcome.group4.umons/register/" ] && break; i=$((i+1)); done
            b=$(r443)
            case "$a" in "301 https://welcome.group4.umons/register/") ok=yes ;; *) ok=no ;; esac
            case "$b" in 200|30[0-9]) ;; *) ok=no ;; esac
            if [ "$ok" = yes ]; then
                echo "   RESULT: done (http://.../register/ -> $a; https -> $b). Backup in $B8"
                echo "   way back: cp -a $B8/$(basename "$TF") $TF && nginx -t && systemctl reload nginx"
            else
                echo "   server blocks loaded by nginx with the new file (who answers on 80):"; ngsum
                put_back; nginx -t >/dev/null 2>&1 && systemctl reload nginx
                echo "   RESULT: FAILED (http -> ${a:-nothing}, https -> ${b:-nothing}, after $i s): put back as it was and reloaded"
            fi
        fi
    else
        echo "   RESULT: skipped (N)"
    fi
fi
echo "   Then on pfSense, by hand (web interface, from test): Firewall > NAT > Port Forward > Add:"
echo "     Interface WAN, Protocol TCP, Destination 'WAN address', Destination port HTTP (80),"
echo "     Redirect target IP 10.4.2.11, Redirect target port HTTP (80),"
echo "     Description 'Group 4: HTTP only redirects to HTTPS', Filter rule association 'Add associated filter rule'"
echo "     > Save > Apply Changes."
echo "   Check from test-2: curl -sI http://welcome.group4.umons/ | head -3   (expected: 301 and Location: https://welcome.group4.umons/)"

echo
echo "== End."
