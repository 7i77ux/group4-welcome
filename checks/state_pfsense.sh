#!/bin/sh
# Read-only: state of pfSense (VM 406) after the incident of 2026-12-02. It changes nothing and asks nothing.
# Who logged in to the web configurator, console or SSH and from where; every configuration change kept by pfSense
# (Config History: time, user and address, description); users, their SSH keys and privileges; SSH on or off;
# listening ports; processes that do not belong to a firewall; cron; packages; firewall rules and port forwards
# (server of ice, SSH), our rules in the order they apply and the content of the aliases; files changed in the last 30 days where an intruder would hide something; integrity of the
# installed programs (pkg check). Passwords and hashes are never printed.
# Run it from the web configurator: Diagnostics > Command Prompt > Execute Shell Command (paste one line):
#   fetch -qo /tmp/state_pfsense.sh https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_pfsense.sh && sha256 -q /tmp/state_pfsense.sh && sh /tmp/state_pfsense.sh
# or from the console, option 8 (shell), with the same line.
LC_ALL=C; export LC_ALL
CF=/cf/conf/config.xml; [ -f "$CF" ] || CF=/conf/config.xml
p() { printf '   %-34s %s\n' "$1" "$2"; }
lg() { for f in "$@"; do [ -f "$f" ] || continue; case "$f" in *.bz2) bzcat "$f" ;; *.gz) zcat "$f" ;; *.xz) xzcat "$f" ;; *) cat "$f" ;; esac; done 2>/dev/null; }

echo "== pfSense $(hostname), $(cat /etc/version 2>/dev/null), FreeBSD $(uname -r) - $(date '+%F %T %Z') (UTC $(date -u '+%T'))"
p "up since" "$(uptime | sed 's/.*up \([^,]*\),.*/\1/')"
p "time servers (ntpq)" "$(ntpq -pn 2>/dev/null | awk 'NR>2 {print $1}' | tr '\n' ' ')"

echo "-- accounts"
p "accounts with a shell" "$(awk -F: '$7 !~ /(nologin|false)$/ && $1 !~ /^#/ {printf "%s(uid %s) ", $1, $3}' /etc/passwd)"
awk '/<user>/ {u=1; n=""; s=""; d=""; k="no SSH key"; e=""; pr=0}
     u && /<name>/ {x=$0; gsub(/.*<name>|<\/name>.*/, "", x); if (n == "") n = x}
     u && /<scope>/ {x=$0; gsub(/.*<scope>|<\/scope>.*/, "", x); s = x}
     u && /<disabled/ {d = ", DISABLED"}
     u && /<authorizedkeys>[^<]/ {k = "HAS SSH KEYS"}
     u && /<expires>/ {x=$0; gsub(/.*<expires>|<\/expires>.*/, "", x); e = x}
     u && /<priv>/ {pr++}
     /<\/user>/ {if (u) printf "   user %-29s scope %s%s, %s, %d privileges, expires: %s\n", n, s, d, k, pr, (e == "" ? "never" : e); u=0}' "$CF"
p "SSH in the configuration" "$(awk '/<ssh>/ {f=1} f && /<enable>/ {print "ENABLED"} /<\/ssh>/ {f=0}' "$CF" | head -1)"
x=$(sockstat -4 -6 -l 2>/dev/null | awk '$6 ~ /:22$/ {print $2}' | sort -u | tr '\n' ' ')
p "listening on 22" "${x:-nothing (SSH off)}"
x=$(find / -xdev -name 'authorized_keys*' -type f 2>/dev/null | tr '\n' ' ')
p "authorized_keys files" "${x:-none}"

echo "-- logins (web configurator, SSH, console), whole log"
A=$(lg /var/log/auth.log.*.bz2 /var/log/auth.log.* /var/log/auth.log)
p "web logins OK (user from)" "$(echo "$A" | grep 'Successful login for user' | sed -E "s/.*user '([^']+)' from: ([0-9a-f.:]+).*/\1 \2/" | sort | uniq -c | awk '{printf "%s from %s (%s); ", $2, $3, $1}')"
p "web logins refused (from)" "$(echo "$A" | grep -i 'authentication error' | grep -oE 'from: [0-9a-f.:]+' | sort | uniq -c | awk '{printf "%s (%s); ", $3, $1}')"
p "SSH logins (user from)" "$(echo "$A" | grep -E 'sshd.*Accepted' | sed -E 's/.*Accepted [a-z-]+ for ([^ ]+) from ([0-9a-f.:]+).*/\1 \2/' | sort | uniq -c | awk '{printf "%s from %s (%s); ", $2, $3, $1}')"
p "console logins" "$(echo "$A" | grep -cE 'login.*(LOGIN|login) .* ON tty|ROOT LOGIN')"
p "first and last line of the log" "$(echo "$A" | grep . | sed -n '1p;$p' | cut -c1-19 | tr '\n' ' ')"
echo "   last 8 web logins:"
echo "$A" | grep -E 'Successful login for user|authentication error' | tail -n 8 | cut -c1-150 | sed 's/^/     /'

echo "-- configuration changes kept by pfSense (Config History), newest first"
{
    for f in "$CF" /cf/conf/backup/config-*.xml; do
        [ -f "$f" ] || continue
        awk '/<revision>/ {r=1} r && /<time>/ {x=$0; gsub(/.*<time>|<\/time>.*/, "", x); t=x}
             r && /<description>/ {x=$0; gsub(/.*<description>(<!\[CDATA\[)?|(\]\]>)?<\/description>.*/, "", x); d=x}
             r && /<username>/ {x=$0; gsub(/.*<username>(<!\[CDATA\[)?|(\]\]>)?<\/username>.*/, "", x); u=x}
             /<\/revision>/ {if (r) print t "|" u "|" d; r=0}' "$f"
    done
} | sort -t'|' -k1,1nr -u | head -n 40 | while IFS='|' read -r t u d; do
    printf '   %s  %-34s %s\n' "$(date -r "$t" '+%F %H:%M' 2>/dev/null || echo "$t")" "$(echo "$u" | cut -c1-34)" "$(echo "$d" | cut -c1-90)"
done

echo "-- services and processes"
echo "   listening (protocol address program):"
sockstat -4 -6 -l 2>/dev/null | awk 'NR>1 {print $5" "$6" "$2}' | sort -u | sed 's/^/     /'
x=$(ps -axww -o user,pid,lstart,command 2>/dev/null | grep -iE 'python|perl |[^a-z]nc |ncat|socat|curl |wget|fetch -|ice\.py|ice2|poiuytre|expect|/tmp/' | grep -vE 'grep|state_pfsense')
p "unusual processes" "${x:+see below}"; [ -n "$x" ] && echo "$x" | cut -c1-150 | sed 's/^/     /'
[ -z "$x" ] && p "" "none (python, perl, nc, curl, wget, expect, programs in /tmp)"
echo "   /etc/crontab (lines that are not comments):"
grep -vE '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null | cut -c1-140 | sed 's/^/     /'
p "personal crontabs" "$(ls /var/cron/tabs 2>/dev/null | tr '\n' ' ')"
p "packages added to pfSense" "$(pkg info 2>/dev/null | awk '/^pfSense-pkg/ {printf "%s ", $1}')"

echo "-- firewall (pf)"
R=$(pfctl -sr 2>/dev/null)
p "rules loaded" "$(echo "$R" | grep -c .)"
p "rules with 10.222.0.86 (ice)" "$(echo "$R" | grep -c '10\.222\.0\.86')"
p "rules blocking port 22 (SSH)" "$(echo "$R" | grep -E '^block' | grep -cE 'port = (ssh|22)')"
echo "   pass rules on the WAN (vtnet0):"
echo "$R" | grep -E '^pass in' | grep 'on vtnet0' | cut -c1-150 | sed 's/^/     /'
echo "   port forwards (rdr):"
pfctl -sn 2>/dev/null | grep -E '^rdr' | cut -c1-150 | sed 's/^/     /'
p "packets to ice blocked (this log)" "$(grep -c '10\.222\.0\.86' /var/log/filter.log 2>/dev/null)"

echo "-- our rules as loaded in pf, in the order they apply (the first that matches wins)"
pfctl -sr 2>/dev/null | grep 'USER_RULE' | sed -E 's/ label "id:[0-9]+"//; s/ ridentifier [0-9]+//; s/ flags S\/SA//' | cut -c1-170 | sed 's/^/     /'
echo "-- aliases (pf tables) and what they contain"
for t in $(pfctl -sT 2>/dev/null | grep -vE '^(bogons|bogonsv6|virusprot|sshguard|webConfiguratorlockout|snort2c)$'); do
    printf '     %-26s %s\n' "$t" "$(pfctl -t "$t" -T show 2>/dev/null | head -n 20 | tr -s ' \n' ' ')"
done

echo "-- files changed in the last 30 days (where an intruder would hide something)"
find /root /usr/local/www /usr/local/bin /usr/local/sbin /usr/local/etc /boot /etc/rc.d /usr/local/etc/rc.d -xdev -type f -mtime -30 2>/dev/null \
    | grep -vE '\.(pid|sock)$|/boot/kernel/linker\.hints' | head -n 40 | while read -r f; do
    printf '     %s  %s\n' "$(stat -f '%Sm' -t '%F %H:%M' "$f")" "$f"
done
p "web configurator files changed (30 days)" "$(find /usr/local/www -xdev -type f -mtime -30 2>/dev/null | wc -l | tr -d ' ')"

echo "-- integrity of the installed programs (pkg check, about a minute)"
C=$(pkg check -s -a 2>&1 | grep -iE 'checksum mismatch|missing')
p "files different from their package" "$(echo "$C" | grep -c .)"
echo "$C" | head -n 15 | cut -c1-150 | sed 's/^/     /'

echo "== End. Look first at: web logins from addresses that are not ours (only 10.4.1.x of the LAN should appear), changes in the"
echo "   Config History that nobody of the team made, users or SSH keys we do not know, files that differ from their package."
