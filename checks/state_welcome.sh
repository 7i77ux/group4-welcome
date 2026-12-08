#!/bin/sh
# welcome only. Suricata: load our own rules for the worm ice (sid 1004001-1004003). Every change asks [y/N] (Enter = no).
#   0. state before, read-only: Suricata (last start, HOME_NET, rule files read, our rules on disk, rules loaded),
#      memory, connections and services (mail, web, DNS, Wazuh agent, packets seen by Suricata)
#   1. [y/N] /etc/suricata/rules/group4-ice.rules with the 3 rules (1004003 at most 1 alert per minute per machine);
#      test of these 3 rules alone (suricata -T -S: light, the 53,000 ET Open rules are not loaded a second time)
#   2. [y/N] copy of suricata.yaml in /root/fixes-backup-<date>-suricata/, the file added under rule-files:, test again;
#      put back on failure
#   3. [y/N] restart of Suricata (about a minute without IDS; mail and web are not touched: Suricata only watches a
#      copy of the traffic), wait for "Engine started", rules loaded = before + 3, 0 failed; on failure put back
#   4. tests that could fail: our 3 rules in the load, errors in the log, packets captured after the restart, and
#      [y/N] a DNS query for a random name under safeupdate.umons (only a name lookup, no connection to the server
#      of ice) must raise alert 1004001 within 15 s
#   5. connections and services after, compared with before
#   6. short summary
# The previous content of this script (HOME_NET step, read-only check, disinfection) is in the git history.
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_welcome.sh && sudo sh state_welcome.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
{ [ "$(hostname)" = welcome ] || ip -4 -o addr show 2>/dev/null | grep -qE ' 10\.4\.(255|2)\.11/'; } \
    || { echo "Run it on welcome, not on $(hostname)."; exit 1; }
command -v suricata >/dev/null 2>&1 || { echo "Suricata is not installed here."; exit 1; }

Y=/etc/suricata/suricata.yaml; L=/var/log/suricata/suricata.log; FL=/var/log/suricata/fast.log
EV=/var/log/suricata/eve.json; SL=/var/log/suricata/stats.log
RF=/etc/suricata/rules/group4-ice.rules
BK=/root/fixes-backup-$(date +%F_%H%M%S)-suricata
T=$(mktemp -d 2>/dev/null) || { echo "mktemp failed"; exit 1; }
trap 'rm -rf "$T"' EXIT
RULE='^[[:space:]]*(alert|drop|reject|pass)[[:space:]].*sid:[[:space:]]*100400[123][[:space:]]*;'
LINE='^[[:space:]]*-[[:space:]]*suricata\.rules[[:space:]]*(#.*)?$'
R1=skipped; R2=skipped; R3=skipped; R4=skipped; LOAD0=; LOAD1=

sec() { printf '\n-- %s\n' "$1"; }
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
nl() { if [ -f "$L" ]; then wc -l < "$L"; else echo 0; fi; }
cnt() { a=$(grep -c "\[1:$1:" "$FL" 2>/dev/null); b=$(grep -c "\"signature_id\":$1[,}]" "$EV" 2>/dev/null); echo $(( ${a:-0} + ${b:-0} )); }
backup() { [ -d "$BK" ] || { mkdir -p "$BK" && chmod 700 "$BK"; } || return 1; cp -a "$1" "$BK/"; }
started() { systemctl show -p ActiveEnterTimestamp --value suricata 2>/dev/null; }
epoch() { date -d "$1" +%s 2>/dev/null || echo 0; }
# files Suricata reads: default-rule-path + rule-files of suricata.yaml (absolute names kept as they are)
readfiles() {
    drp=$(awk '/^default-rule-path:/ {print $2; exit}' "$Y" 2>/dev/null | tr -d '"')
    awk '/^rule-files:/ {f=1; next}
         f && (/^[[:space:]]*#/ || /^[[:space:]]*$/) {next}
         f && /^[[:space:]]*-[[:space:]]/ {sub(/^[[:space:]]*-[[:space:]]*/, ""); sub(/[[:space:]]+#.*$/, ""); gsub(/"/, ""); print; next}
         f {exit}' "$Y" 2>/dev/null |
    while read -r r; do case "$r" in /*) echo "$r" ;; *) echo "${drp%/}/$r" ;; esac; done
}
inlist() { readfiles | grep -qxF "$RF"; }
# rules loaded at a start: "N rules successfully loaded, M rules failed" -> "N M"
loadnum() { echo "$1" | grep 'successfully loaded' | tail -n 1 | sed -nE 's/.* ([0-9]+) rules successfully loaded, ([0-9]+) rules failed.*/\1 \2/p'; }
# test of the configuration with our 3 rules only (-S = only this rule file): light on memory
ltest() { timeout 300 suricata -T -c "$Y" -S "$RF" > "$T/test.out" 2>&1; }
tshow() { grep -iE 'error|warn|successfully|rules' "$T/test.out" | tail -n 5 | cut -c1-200 | sed 's/^/     /'; }
# connections and services, one line each "name: value" (compared before / after)
conn() {
    for s in suricata postfix dovecot nginx mariadb; do echo "service $s: $(systemctl is-active "$s" 2>/dev/null)"; done
    p=$(systemctl list-units --type=service --all --no-legend --plain 'php*-fpm*' 2>/dev/null | awk '{print $1; exit}')
    echo "service ${p:-php-fpm}: $( [ -n "$p" ] && systemctl is-active "$p" 2>/dev/null || echo missing)"
    w=$(sed -n "s/^status='\(.*\)'/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null)
    echo "wazuh agent: ${w:-not found}"
    for port in 25 587 993 443 80; do
        if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$port\$"; then echo "port $port: listening"; else echo "port $port: CLOSED"; fi
    done
    echo "https page: $(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://127.0.0.1/ 2>/dev/null)"
    g=$(timeout 10 openssl s_client -connect 127.0.0.1:993 -quiet </dev/null 2>/dev/null | head -n 1 | cut -c1-4)
    echo "imaps greeting: $(case "$g" in '* OK'*) echo OK ;; *) echo NONE ;; esac)"
    echo "dns via ns1: $(getent hosts mail.group4.umons >/dev/null 2>&1 && echo resolves || echo FAILS)"
}
# packets seen by Suricata, from the last block of stats.log: "packets drops"
# (only the last block: Suricata does not write the counters that are 0, so an older block would give old values)
capt() { awk -F'|' '/^Date:/ {p=""; d=""} /^capture.kernel_packets/ {p=$3} /^capture.kernel_drops/ {d=$3} END {gsub(/ /,"",p); gsub(/ /,"",d); print (p==""?0:p), (d==""?0:d)}' "$SL" 2>/dev/null; }

cat > "$T/want" <<'EOF'
# Group 4: our own rules for the worm ice (local sid range 1000000-1999999). Written by checks/state_welcome.sh.
alert dns $HOME_NET any -> any any (msg:"GROUP4 ice: DNS query safeupdate.umons"; dns.query; content:"safeupdate.umons"; nocase; sid:1004001; rev:1;)
alert tls $HOME_NET any -> any any (msg:"GROUP4 ice: TLS to safeupdate.umons"; tls.sni; content:"safeupdate.umons"; nocase; sid:1004002; rev:1;)
alert ip $HOME_NET any -> 10.222.0.86 any (msg:"GROUP4 ice2: traffic to its server 10.222.0.86"; threshold: type limit, track by_src, count 1, seconds 60; sid:1004003; rev:2;)
EOF

echo "== Suricata on $(hostname): our rules for ice - $(date '+%F %T')"

sec "0. state before (read-only)"
since=$(started); S0=$(epoch "$since")
echo "   Suricata: $(systemctl is-active suricata 2>/dev/null), last start: ${since:-never}"
echo "   $(grep -nE '^[[:space:]]*HOME_NET:' "$Y" 2>/dev/null | head -n 1 | tr -s ' ')"
ym=$(stat -c %Y "$Y" 2>/dev/null || echo 0)
if [ "$ym" -gt "$S0" ]; then
    echo "   suricata.yaml changed on $(date -d "@$ym" '+%F %T'), AFTER the last start: what it says now (HOME_NET too)"
    echo "   is not active yet; it becomes active at the restart of step 3"
else
    echo "   suricata.yaml not changed since the last start: what it says is active"
fi
echo "   rule files read:"; readfiles | sed 's/^/     /'
F=$(grep -rlsE "$RULE" /etc/suricata /var/lib/suricata/rules 2>/dev/null | sort -u)
echo "   files with our rules (active lines): ${F:-none}"
LS=$(grep -n 'This is Suricata version' "$L" 2>/dev/null | tail -n 1 | cut -d: -f1)
LOAD0=$(loadnum "$(tail -n +"${LS:-1}" "$L" 2>/dev/null)")
echo "   rules loaded at the last start: ${LOAD0:-unknown} (loaded failed)"
ma=$(awk '/^MemAvailable:/ {printf "%d", $2/1024}' /proc/meminfo)
sw=$(awk '/^SwapTotal:/ {t=$2} /^SwapFree:/ {f=$2} END {printf "%d", (t-f)/1024}' /proc/meminfo)
echo "   memory: ${ma} MB available, ${sw} MB of swap in use"
conn > "$T/before"; sed 's/^/   /' "$T/before"
set -- $(capt); P0=${1:-0}; D0=${2:-0}
echo "   packets seen by Suricata: $P0, dropped by the kernel: $D0"

sec "1. file of our rules: $RF"
echo "   Why: our 3 rules were written but are in no file that Suricata reads. A file of their own, because"
echo "   suricata-update rewrites /var/lib/suricata/rules/suricata.rules at every update."
if [ -f "$RF" ] && cmp -s "$RF" "$T/want"; then
    echo "   RESULT: nothing to do (the file is already there with these rules)"; R1=already
else
    [ -f "$RF" ] && echo "   the file exists with another content: it is copied first, then replaced"
    echo "   content:"; sed 's/^/     /' "$T/want" | cut -c1-200
    echo "   1004003 could fire on every packet: limited to 1 alert per minute per machine (threshold)."
    if ask "Write $RF and test these 3 rules (Suricata keeps running, nothing is loaded yet)?"; then
        had=no; [ -f "$RF" ] && { backup "$RF" || exit 1; had=yes; }
        mkdir -p /etc/suricata/rules && cp "$T/want" "$RF.tmp" && chmod 644 "$RF.tmp" && mv "$RF.tmp" "$RF" || exit 1
        if ltest; then
            echo "   test OK:"; tshow; R1=done; echo "   RESULT: done"
        else
            echo "   test FAILED:"; tshow; R1=FAILED
            if [ "$had" = yes ]; then cp -a "$BK/$(basename "$RF")" "$RF"; else rm -f "$RF"; fi
            echo "   RESULT: FAILED, the file was put back as it was"
        fi
    else
        echo "   RESULT: skipped (N)"
    fi
fi

sec "2. suricata.yaml: read $RF too (list rule-files:)"
CHANGED=no
if inlist; then
    echo "   RESULT: nothing to do ($RF is already in rule-files)"; R2=already
elif ! [ -f "$RF" ] || ! cmp -s "$RF" "$T/want"; then
    echo "   RESULT: skipped (step 1 not done)"
elif [ "$(grep -cE "$LINE" "$Y")" != 1 ]; then
    echo "   RESULT: nothing changed: the line '- suricata.rules' is not there exactly once; add by hand under rule-files:"
    echo "     - $RF"; R2="not changed (check by hand)"
else
    n=$(grep -nE "$LINE" "$Y" | cut -d: -f1)
    echo "   now (line $n): $(sed -n "${n}p" "$Y")"
    echo "   new line after it, same indentation:  - $RF"
    if ask "Copy suricata.yaml to $BK, add the line and test again?"; then
        backup "$Y" || exit 1
        awk -v add="$RF" -v n="$n" '{print} NR==n {match($0, /^[[:space:]]*-[[:space:]]*/); print substr($0, 1, RLENGTH) add}' \
            "$Y" > "$T/yaml" && cat "$T/yaml" > "$Y"
        echo "   after:"; sed -n "${n},$((n+1))p" "$Y" | sed 's/^/     /'
        if inlist && ltest; then
            CHANGED=yes; R2=done; echo "   RESULT: done, test OK (backup in $BK)"
        else
            tshow; cp -a "$BK/suricata.yaml" "$Y"; R2=FAILED; echo "   RESULT: FAILED, suricata.yaml put back as it was"
        fi
    else
        echo "   RESULT: skipped (N)"
    fi
fi

sec "3. restart of Suricata, so that it loads the new file"
NEED=no
if inlist; then
    [ "$(stat -c %Y "$Y")" -gt "$S0" ] && NEED=yes
    [ "$(stat -c %Y "$RF")" -gt "$S0" ] && NEED=yes
fi
NEW=
if ! inlist; then
    echo "   RESULT: skipped ($RF is not in rule-files)"
elif [ "$NEED" = no ] && [ "$(systemctl is-active suricata 2>/dev/null)" = active ]; then
    echo "   RESULT: nothing to do (Suricata started after the last change)"; R3=already
else
    echo "   Suricata loads 53,000 rules again: about a minute without IDS. Mail and web keep working: Suricata only"
    echo "   watches a copy of the traffic, it is not in the path of the packets. Memory now: ${ma} MB available."
    [ "${ma:-0}" -lt 400 ] && echo "   WARNING: less than 400 MB available: better answer N and restart later"
    if ask "Restart Suricata now?"; then
        n0=$(nl); systemctl restart suricata
        up=no; i=0
        while [ $i -lt 180 ]; do
            sleep 1; i=$((i+1))
            [ "$(nl)" -lt "$n0" ] && n0=0
            tail -n +"$((n0+1))" "$L" 2>/dev/null | grep -qi 'engine started' && { up=yes; break; }
            [ "$(systemctl is-active suricata 2>/dev/null)" = failed ] && break
        done
        NEW=$(tail -n +"$((n0+1))" "$L" 2>/dev/null)
        LOAD1=$(loadnum "$NEW")
        echo "   rules loaded now: ${LOAD1:-unknown} (loaded failed); before: ${LOAD0:-unknown}"
        if [ "$up" = yes ]; then
            R3="done ($i s)"; echo "   RESULT: done, engine started after $i s"
            [ "$CHANGED" = yes ] && echo "   way back: cp -a $BK/suricata.yaml $Y && systemctl restart suricata"
        else
            echo "   no 'Engine started' within $i s (state $(systemctl is-active suricata 2>/dev/null)):"
            echo "$NEW" | grep -iE 'error' | tail -n 3 | cut -c1-200 | sed 's/^/     /'
            if [ "$CHANGED" = yes ]; then
                cp -a "$BK/suricata.yaml" "$Y"; systemctl restart suricata
                R3="FAILED, put back"; echo "   RESULT: FAILED, suricata.yaml put back as it was and Suricata restarted"
            else
                R3=FAILED; echo "   RESULT: FAILED, nothing put back (suricata.yaml not changed by this run); journalctl -u suricata -n 30"
            fi
        fi
    else
        echo "   RESULT: skipped (N)"
    fi
fi

sec "4. tests that could fail"
since2=$(started); S1=$(epoch "$since2")
LOADED=no
if inlist && [ "$(systemctl is-active suricata 2>/dev/null)" = active ] \
   && [ "$S1" -ge "$(stat -c %Y "$RF")" ] && [ "$S1" -ge "$(stat -c %Y "$Y")" ]; then LOADED=yes; fi
LS=$(grep -n 'This is Suricata version' "$L" 2>/dev/null | tail -n 1 | cut -d: -f1)
LAST=$(tail -n +"${LS:-1}" "$L" 2>/dev/null)
[ -n "$LOAD1" ] || LOAD1=$(loadnum "$LAST")
set -- $LOAD0; l0=${1:-0}; set -- $LOAD1; l1=${1:-0}; f1=${2:-0}
TF=0
t() { if [ "$2" = ok ]; then echo "   OK    $1"; else echo "   FAIL  $1"; TF=$((TF+1)); fi; }
t "Suricata active" "$( [ "$(systemctl is-active suricata 2>/dev/null)" = active ] && echo ok)"
t "our file in rule-files and loaded at the last start" "$( [ "$LOADED" = yes ] && echo ok)"
t "rules failed at the last start: $f1" "$( [ "$f1" = 0 ] && echo ok)"
if [ "$S1" -gt "$S0" ] && [ -n "$LOAD1" ]; then
    t "rules loaded: $l1, before $l0 (expected +3)" "$( [ "$l1" -eq $((l0+3)) ] && echo ok)"
else
    echo "   -     rules loaded: ${l1} (no new start in this run)"
fi
ER=$(echo "$LAST" | grep -iE 'error' | grep -iE 'group4|100400[123]|rule' | tail -n 3)
t "no errors on rules in the log of the last start" "$( [ -z "$ER" ] && echo ok)"
[ -n "$ER" ] && echo "$ER" | cut -c1-200 | sed 's/^/         /'
if [ "$S1" -gt "$S0" ]; then
    sleep 10; set -- $(capt); P1=${1:-0}; D1=${2:-0}
    t "packets captured after the restart: $P1 (dropped $D1)" "$( [ "$P1" -gt 0 ] && echo ok)"
fi
if [ "$LOADED" != yes ]; then
    echo "   -     alert test skipped: our rules are not loaded"
elif ask "Test alert 1004001 now (only a name lookup, no connection to the server of ice)?"; then
    n0=$(cnt 1004001); name="check$(date +%s).safeupdate.umons"
    if command -v dig >/dev/null 2>&1; then dig +short +time=2 +tries=1 "$name" >/dev/null 2>&1; else getent hosts "$name" >/dev/null 2>&1; fi
    i=0; while [ $i -lt 15 ]; do sleep 1; i=$((i+1)); [ "$(cnt 1004001)" -gt "$n0" ] && break; done
    if [ "$(cnt 1004001)" -gt "$n0" ]; then
        t "alert 1004001 raised after $i s for $name" ok; R4=WORKING
        grep '\[1:1004001:' "$FL" 2>/dev/null | tail -n 1 | cut -c1-170 | sed 's/^/         /'
    else
        t "alert 1004001 within 15 s for $name" no; R4="NO ALERT"
    fi
else
    echo "   -     alert test skipped (N)"
fi
echo "   (1004002 and 1004003 are not tested: they need a connection to the server of ice, blocked on pfSense)"

sec "5. connections and services after, compared with before"
conn > "$T/after"
CH=$(diff "$T/before" "$T/after" | sed -n 's/^> //p')
if [ -z "$CH" ]; then echo "   same as before:"; sed 's/^/     /' "$T/after"
else echo "   CHANGED (before -> after):"; diff "$T/before" "$T/after" | grep -E '^[<>]' | sed 's/^/     /'; fi

sec "6. summary"
echo "   1. file of our rules:     $R1"
echo "   2. suricata.yaml:         $R2"
echo "   3. restart:               $R3"
echo "   4. tests:                 $TF failed; alert test: $R4"
echo "   rules loaded:             ${l1:-?} (before ${l0:-?}), failed ${f1:-?}"
echo "   connections and services: $( [ -z "$CH" ] && echo unchanged || echo "CHANGED, see section 5")"
if [ "$LOADED" = yes ]; then echo "   RESULT: our rules for ice are LOADED"
elif inlist; then echo "   RESULT: our rules are in rule-files but NOT ACTIVE YET (Suricata not restarted after the change)"
else echo "   RESULT: our rules are NOT LOADED"; fi
[ -d "$BK" ] && echo "   backups: $BK"
echo
echo "== End. Only steps 1, 2, 3 change something, each after y."
