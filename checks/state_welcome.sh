#!/bin/sh
# welcome only, READ-ONLY: are our own Suricata rules for ice (sid 1004001-1004003) loaded and working?
#   1. Suricata service: active, last start
#   2. files on welcome that contain our rules (active lines, not commented), and which sids each one has
#   3. files Suricata reads (default-rule-path + rule-files of suricata.yaml): is our file among them?
#   4. last start in suricata.log: rules loaded, errors on our rules
#   5. alerts of our rules already raised (fast.log, eve.json)
#   6. optional [y/N]: test, a DNS query for <random>.safeupdate.umons (only a name lookup, no connection to the
#      server of ice) must raise the alert 1004001 within 15 s
# Nothing is changed. The previous content of this script (disinfection and state of welcome) is in the git history.
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_welcome.sh && sudo sh state_welcome.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
Y=/etc/suricata/suricata.yaml; L=/var/log/suricata/suricata.log; FL=/var/log/suricata/fast.log; EV=/var/log/suricata/eve.json
RULE='^[[:space:]]*(alert|drop|reject|pass)[[:space:]].*sid:[[:space:]]*100400[123][[:space:]]*;'
sec() { printf '\n-- %s\n' "$1"; }
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
cnt() { a=$(grep -c "\[1:$1:" "$FL" 2>/dev/null); b=$(grep -c "\"signature_id\":$1[,}]" "$EV" 2>/dev/null); echo $(( ${a:-0} + ${b:-0} )); }
echo "== Our Suricata rules for ice on $(hostname) - read-only - $(date '+%F %T')"

sec "1. Suricata service"
st=$(systemctl is-active suricata 2>/dev/null); since=$(systemctl show -p ActiveEnterTimestamp --value suricata 2>/dev/null)
S0=$(date -d "$since" +%s 2>/dev/null) || S0=0
echo "   state: ${st:-unknown}; last start: ${since:-never}"

sec "2. files on welcome that contain our rules (sid 1004001-1004003)"
FOUND=$(grep -rlsE "$RULE" /etc/suricata /var/lib/suricata/rules 2>/dev/null | sort -u)
if [ -z "$FOUND" ]; then
    echo "   none"
else
    for f in $FOUND; do
        printf '   %s (changed %s): %s\n' "$f" "$(stat -c %y "$f" | cut -c1-19)" \
            "$(grep -E "$RULE" "$f" | grep -oE 'sid:[[:space:]]*100400[123]' | tr -d ' ' | sort -u | tr '\n' ' ')"
    done
fi
c=$(grep -rhsE '^[[:space:]]*#.*sid:[[:space:]]*100400[123]' /etc/suricata /var/lib/suricata/rules 2>/dev/null | grep -c .)
[ "$c" -gt 0 ] && echo "   (also $c commented lines with our sids: commented rules are not loaded)"

sec "3. files Suricata reads ($Y)"
DRP=$(awk '/^default-rule-path:/ {print $2; exit}' "$Y" 2>/dev/null | tr -d '"')
RF=$(awk '/^rule-files:/ {f=1; next}
          f && (/^[[:space:]]*#/ || /^[[:space:]]*$/) {next}
          f && /^[[:space:]]*-[[:space:]]/ {sub(/^[[:space:]]*-[[:space:]]*/, ""); sub(/[[:space:]]+#.*$/, ""); gsub(/"/, ""); print; next}
          f {exit}' "$Y" 2>/dev/null)
READ=$(for r in $RF; do case "$r" in /*) echo "$r" ;; *) echo "${DRP%/}/$r" ;; esac; done)
echo "   default-rule-path: ${DRP:-not set}"
echo "   rule-files:"
for r in $READ; do if [ -f "$r" ]; then echo "     $r"; else echo "     $r   (missing)"; fi; done
[ -n "$READ" ] || echo "     (none found)"
USED=; for f in $FOUND; do for r in $READ; do [ "$f" = "$r" ] && USED="$USED $f"; done; done
USED=${USED# }

sec "4. last start of Suricata (suricata.log)"
LS=$(grep -n 'This is Suricata version' "$L" 2>/dev/null | tail -n 1 | cut -d: -f1)
LAST=$(tail -n +"${LS:-1}" "$L" 2>/dev/null)
echo "$LAST" | grep -m1 'This is Suricata version' | sed 's/^/   /'
echo "$LAST" | grep -E 'rules successfully loaded|rule files processed' | tail -n 1 | sed 's/^/   /'
ERR=$(echo "$LAST" | grep -iE 'error' | grep -E 'GROUP4|100400[123]' | tail -n 3)
[ -n "$ERR" ] && { echo "   errors on our rules:"; echo "$ERR" | cut -c1-200 | sed 's/^/     /'; }

sec "5. alerts of our rules already raised (fast.log + eve.json)"
for s in 1004001 1004002 1004003; do echo "   sid $s: $(cnt $s)"; done
grep -E '\[1:100400[123]:' "$FL" 2>/dev/null | tail -n 1 | cut -c1-160 | sed 's/^/   last: /'

sec "result"
NEWER=; for f in $USED; do [ "$(stat -c %Y "$f")" -gt "$S0" ] && NEWER="$NEWER $f"; done
if [ -z "$FOUND" ]; then
    echo "   NOT LOADED: our rules are not on welcome"; OK=no
elif [ -z "$USED" ]; then
    echo "   NOT LOADED: the rules are in $(echo $FOUND), but suricata.yaml does not read that file (add it under rule-files:)"; OK=no
elif [ "$st" != active ]; then
    echo "   NOT ACTIVE: Suricata is not running"; OK=no
elif [ -n "$ERR" ]; then
    echo "   NOT LOADED: Suricata refused our rules at its last start (errors above)"; OK=no
elif [ -n "$NEWER" ]; then
    echo "   NOT ACTIVE YET:$NEWER changed after the last start of Suricata: it needs a restart (systemctl restart suricata)"; OK=no
else
    echo "   LOADED: $USED is read by Suricata and did not change since its last start ($since)"; OK=yes
fi
for f in $USED; do
    if [ "$f" = /var/lib/suricata/rules/suricata.rules ] && ! grep -qsE '^[[:space:]]*local:' /etc/suricata/update.yaml; then
        echo "   WARN: they are in suricata.rules, which suricata-update rewrites at every update: keep them in their own file"
    fi
done

sec "6. test (optional): DNS query for a random name under safeupdate.umons"
if [ "$OK" != yes ]; then
    echo "   skipped: the rules are not loaded"
elif ask "Test now (only a name lookup, no connection to the server of ice)?"; then
    n0=$(cnt 1004001); name="check$(date +%s).safeupdate.umons"
    if command -v dig >/dev/null 2>&1; then dig +short +time=2 +tries=1 "$name" >/dev/null 2>&1; else getent hosts "$name" >/dev/null 2>&1; fi
    i=0; while [ $i -lt 15 ]; do sleep 1; i=$((i+1)); [ "$(cnt 1004001)" -gt "$n0" ] && break; done
    if [ "$(cnt 1004001)" -gt "$n0" ]; then
        echo "   WORKING: alert 1004001 raised after $i s for $name"
        grep '\[1:1004001:' "$FL" 2>/dev/null | tail -n 1 | cut -c1-160 | sed 's/^/     /'
    else
        echo "   NO ALERT within 15 s for $name: the rule is loaded but did not fire (check the card and HOME_NET)"
    fi
else
    echo "   skipped (N)"
fi
echo
echo "== End. Nothing was changed."
