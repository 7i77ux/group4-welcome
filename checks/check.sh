#!/bin/sh
# READ-ONLY health check of one VM of Group 4: did we break something? It changes nothing on the system; it only
# writes its own report on the Desktop of the user who ran sudo (check-<date>-<machine>.txt) and deletes itself
# if it was downloaded into /tmp.
# The same script on every machine: it finds which one it is by its addresses (or give it: welcome ns1 siem test test2).
#   every Linux VM: failed services, disk, network and addresses, DNS, traces of the attack of 2026-12-02 (ice, aptusr,
#            mother, key), SSH, password of user still the template one (W1), certificate exceptions of Firefox
#   welcome: web, mail (Postfix, Dovecot, MariaDB lookups), TLS on 25/443/587/993, certificate, Suricata, Wazuh agent,
#            customer data (where the mail of root and mother went, refused database logins), automatic blocking,
#            Dovecot (files changed and by whom, backups against now, login settings, logins per password format)
#   ns1:     BIND, our zone, reverse, names of the other groups and of the Internet, Wazuh agent, automatic blocking
#   siem:    Wazuh indexer, manager, dashboard, Filebeat, API, disk, agents connected, alerts (Suricata) received,
#            agent.conf of the agents, automatic blocking (active response, white list, blocks today), pfSense changes
#   test, test2 (Employee 1 and 2): our services seen as a customer (DNS, HTTPS, port 80 closed, SMTP, IMAPS),
#            the pages of the providers (Group 7, Group 8)
# Run it as root:
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/check.sh && sudo sh check.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }

SIEM=10.4.1.5; PUB=10.4.255.1
DATE=$(date +%F_%H%M%S)
H=$(hostname)
IPS=$(ip -4 -o addr show 2>/dev/null | awk '$2!="lo" {split($4,a,"/"); print a[1]}')
MACS=$(ip -br link 2>/dev/null | awk '$1!="lo" {print tolower($3)}')
has_ip() { echo "$IPS" | grep -qx "$1"; }
has_mac() { echo "$MACS" | grep -qx "$1"; }
M=${1:-}
if [ -z "$M" ]; then
    if has_ip 10.4.2.11; then M=welcome
    elif has_ip 10.4.2.10; then M=ns1
    elif has_mac bc:24:11:08:d2:52 || has_ip 10.4.1.5; then M=siem
    elif has_mac bc:24:11:60:a5:ef; then M=test
    elif has_mac bc:24:11:cd:27:c1 || has_ip 10.4.255.20; then M=test2
    fi
fi
case "$M" in
    welcome|ns1|siem|test|test2) ;;
    *) echo "Machine not recognised ($H, $(echo $IPS)). Give it: sudo sh $0 welcome|ns1|siem|test|test2"; exit 2 ;;
esac

U=${SUDO_USER:-}; [ -z "$U" ] || [ "$U" = root ] && U=$(getent passwd 1000 | cut -d: -f1)
UH=; [ -n "$U" ] && UH=$(getent passwd "$U" | cut -d: -f6)
DESK=$UH/Desktop; [ -n "$UH" ] && [ -d "$DESK" ] || DESK=${UH:-/root}; [ -d "$DESK" ] || DESK=/root
OUT=$DESK/check-$DATE-$M.txt
L=$(mktemp) || exit 1

# ---------- helpers
ok()   { printf '   OK   %-42s %s\n' "$1" "$2"; echo "OK" >> "$L"; }
warn() { printf '   WARN %-42s %s\n' "$1" "$2"; printf 'WARN %s: %s\n' "$1" "$2" >> "$L"; }
fail() { printf '   FAIL %-42s %s\n' "$1" "$2"; printf 'FAIL %s: %s\n' "$1" "$2" >> "$L"; }
info() { printf '   info %-42s %s\n' "$1" "$2"; }
sec()  { printf '\n-- %s\n' "$1"; }
svc() {
    for s in "$@"; do
        a=$(systemctl is-active "$s" 2>/dev/null); e=$(systemctl is-enabled "$s" 2>/dev/null)
        if [ "$a" = active ] && [ "$e" = enabled ]; then ok "service $s" "active, starts at boot"
        elif [ "$a" = active ]; then warn "service $s" "active but does not start at boot (${e:-?})"
        else fail "service $s" "${a:-unknown} (at boot: ${e:-?})"; fi
    done
}
listening() { ss -Htln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"; }
net_listen() { ss -Htln 2>/dev/null | awk '{print $4}' | grep -E "[:.]$1\$" | grep -qvE '^(127\.|\[::1\]|\[::ffff:127\.)'; }
ports() { for p in "$@"; do if listening "$p"; then ok "port $p" "listening"; else fail "port $p" "not listening"; fi; done; }
tcp() { timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
age_min() { [ -e "$1" ] && echo $(( ($(date +%s) - $(stat -c %Y "$1")) / 60 )); }
tls_ok() { grep -q 'Protocol version'; }
dmask() { sed -E 's#(://[^:/@[:space:]]+:)[^@[:space:]]+@#\1********@#g; s/((secret|token)[[:space:]]*=[[:space:]]*)[^[:space:]}]+/\1********/Ig; s/(password[[:space:]]*=[[:space:]]*)[^[:space:]}]+/\1********/Ig; s/(password=)[^[:space:]"]+/\1********/Ig; s/\$(1|2[aby]|5|6|7|y)\$[^[:space:]"]+/[hash]/g'; }
nocom() { awk '{ l=$0; o=""; while (1) { if (c) { p=index(l,"-->"); if (!p) { l=""; break }; l=substr(l,p+3); c=0 }; p=index(l,"<!--"); if (!p) { o=o l; break }; o=o substr(l,1,p-1); l=substr(l,p+4); c=1 }; print o }' "$1" 2>/dev/null; }

# ---------- every Linux VM
common() {
    sec "system"
    x=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
    if [ -z "$x" ]; then ok "failed services" "none"; else fail "failed services" "$x"; fi
    x=$(df -P / | awk 'NR==2 {sub("%","",$5); print $5}')
    if [ "$x" -ge 95 ]; then fail "disk /" "$x% used"; elif [ "$x" -ge 85 ]; then warn "disk /" "$x% used"; else ok "disk /" "$x% used"; fi
    info "memory available" "$(free -m | awk '/^Mem/ {print $7" MB of "$2" MB"}')"
    x=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
    if [ "$x" = yes ]; then ok "clock synchronised (NTP)" "yes, $(date '+%F %T')"
    else warn "clock synchronised (NTP)" "no, $(date '+%F %T') (known: W28, left as it is)"; fi

    sec "network"
    GW=$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')
    if [ -z "$GW" ]; then fail "default gateway" "none"
    elif ping -c 1 -W 2 "$GW" >/dev/null 2>&1; then ok "default gateway $GW" "answers"
    else warn "default gateway $GW" "no answer to ping (it may refuse ping)"; fi
    x=$(getent ahostsv4 welcome.group4.umons 2>/dev/null | awk '{print $1; exit}')
    if [ "$x" = "$PUB" ]; then ok "name welcome.group4.umons" "$x (pfSense)"
    elif [ -n "$x" ]; then warn "name welcome.group4.umons" "$x (expected $PUB)"
    else fail "name welcome.group4.umons" "not resolved"; fi
    for ifc in $(ip -4 -o addr show 2>/dev/null | awk '$2!="lo" {print $2}' | sort -u); do
        a=$(ip -4 -o addr show dev "$ifc" 2>/dev/null | awk '{split($4,b,"/"); printf "%s%s ", b[1], (index($0, " dynamic ") ? "(DHCP)" : "")}')
        case "$M" in
            welcome|ns1|siem)
                if echo "$a" | grep -q 'DHCP' || [ "$(echo $a | wc -w)" -gt 1 ]; then warn "addresses of $ifc" "${a}(a server must have only its static address)"
                else ok "addresses of $ifc" "${a}(static)"; fi ;;
            *) info "addresses of $ifc" "$a" ;;
        esac
    done

    sec "traces of the attack of 2026-12-02 (must all be absent)"
    KF="/usr/local/bin/ice.py /usr/local/bin/ice2.py /usr/bin/renicer /usr/bin/resizer /usr/bin/regreat /tmp/ice.py /tmp/ice2.py /tmp/next.py /tmp/poiuytre /tmp/poiuytree /tmp/22_cfg /tmp/.test"
    x=; for f in $KF; do [ -e "$f" ] && x="$x $f"; done
    if [ -z "$x" ]; then ok "files of the attack" "none"; else fail "files of the attack" "back:$x"; fi
    KP='/usr/local/bin/ice[^ ]*\.py|/tmp/(ice|next)[^ ]*\.py|/tmp/poiuytre|/usr/bin/(renicer|resizer|regreat)'
    n=$(cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null | grep -cE "$KP")
    if [ "$n" -eq 0 ]; then ok "cron lines of the attack" "none"; else fail "cron lines of the attack" "$n"; fi
    PP='[p]ython3? /usr/local/bin/[i]ce|[p]ython3? /tmp/[i]ce|[p]oiuytre|/usr/bin/[r]enicer|/usr/bin/[r]esizer|/usr/bin/[r]egreat|[s]afeupdate\.umons'
    n=$(ps -eo args= 2>/dev/null | grep -cE "$PP")
    if [ "$n" -eq 0 ]; then ok "programs of the attack running" "none"; else fail "programs of the attack running" "$n"; fi
    if getent passwd aptusr >/dev/null; then fail "account aptusr" "present"; else ok "account aptusr" "absent"; fi
    if getent passwd mother >/dev/null; then
        s=$(passwd -S mother 2>/dev/null | awk '{print $2}')
        if [ "$s" = L ] && ! id -nG mother 2>/dev/null | grep -qw sudo; then ok "account mother" "locked, not in sudo"
        else fail "account mother" "usable again (passwd -S: ${s:-?}; groups: $(id -nG mother 2>/dev/null))"; fi
    else ok "account mother" "absent"; fi
    n=$(cat /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys* 2>/dev/null | grep -c 'walid@group9')
    if [ "$n" -eq 0 ]; then ok "attacker key walid@group9.umons" "absent"; else fail "attacker key walid@group9.umons" "present ($n)"; fi
    if [ -s /etc/ld.so.preload ]; then fail "/etc/ld.so.preload" "present"; else ok "/etc/ld.so.preload" "absent"; fi
    n=$(ss -Htn 2>/dev/null | grep -c '10\.222\.0\.86'); if [ "$n" -eq 0 ]; then ok "connections to the server of ice" "none"; else fail "connections to the server of ice" "$n"; fi
    info "members of sudo" "$(getent group sudo | cut -d: -f4)"

    sec "SSH"
    if ! listening 22; then ok "SSH" "off (nothing on port 22)"
    else
        [ -d /run/sshd ] || mkdir -p -m 0755 /run/sshd
        if sshd -t 2>/dev/null; then ok "SSH configuration" "valid (sshd -t)"; else fail "SSH configuration" "$(sshd -t 2>&1 | head -1)"; fi
        x=$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin" {print $2}')
        if [ "$x" = no ]; then ok "SSH: root login" "refused"; else fail "SSH: root login" "${x:-?} (must be no)"; fi
        info "SSH: password logins" "$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication" {print $2}')"
    fi

    sec "passwords and certificates"
    d=$(awk -F: '$1=="user" {print $3}' /etc/shadow 2>/dev/null); T0=$(( $(date -u -d 2026-11-04 +%s) / 86400 ))
    if [ -n "$d" ] && [ "$d" -gt 0 ] 2>/dev/null; then
        ds=$(date -u -d "@$((d * 86400))" +%F)
        if [ "$d" -lt "$T0" ]; then warn "password of user" "last changed on $ds: still the one of the course template (W1)"
        else ok "password of user" "changed on $ds, after the template"; fi
    fi
    for f in /home/*/snap/firefox/common/.mozilla/firefox/*/cert_override.txt /home/*/.mozilla/firefox/*/cert_override.txt; do
        [ -f "$f" ] || continue
        h=$(awk 'NF && $1 !~ /^#/ {split($1, a, ":"); print a[1]}' "$f" | sort -u | tr '\n' ' ')
        [ -n "$h" ] || continue
        u=$(echo "$f" | cut -d/ -f3)
        case " $h " in
            *" welcome.group4.umons "*) warn "Firefox of $u: certificate exceptions" "${h}(our site: import the course CA instead)" ;;
            *) info "Firefox of $u: certificate exceptions" "$h" ;;
        esac
    done
}

# ---------- welcome: the two open questions on customer data (2026-12-05)
cust_open() {
    sec "customer data: where the mail of local programs went, refused database logins (since 2026-11-01)"
    info "journal kept since" "$(journalctl --no-pager -o short-iso 2>/dev/null | grep -v '^--' | head -n 1 | cut -c1-10)"
    journalctl --since 2026-11-01 --no-pager -o short-iso 2>/dev/null | grep -E ' postfix/(pickup|local|virtual|smtp|lmtp|pipe|error|bounce|discard)\[' > "$L.pf"
    awk '
        $3 ~ /^postfix\/pickup\[/ && / uid=/ { q=$4; sub(/:$/, "", q); u=$0; sub(/.* uid=/, "", u); sub(/ .*/, "", u); U[q]=u; next }
        / to=</ { q=$4; sub(/:$/, "", q); if (!(q in U)) next
                  to=$0; sub(/.* to=</, "", to); sub(/>.*/, "", to)
                  rl="-"; if ($0 ~ / relay=/) { rl=$0; sub(/.* relay=/, "", rl); sub(/,.*/, "", rl) }
                  st="-"; if ($0 ~ / status=/) { st=$0; sub(/.* status=/, "", st); sub(/ .*/, "", st) }
                  print U[q] "|" (($3 ~ /^postfix\/smtp\[/) ? "OUT" : "local") "|" to "|" rl "|" st }' "$L.pf" \
        | sort | uniq -c | awk '{print $2 "|" $1}' > "$L.pd"
    if [ ! -s "$L.pd" ]; then info "mail sent by local programs" "none in the journal"
    else
        for u in $(cut -d'|' -f1 "$L.pd" | sort -u); do
            nm=$(getent passwd "$u" | cut -d: -f1); [ -n "$nm" ] || nm="(account removed)"
            nl=$(awk -F'|' -v u="$u" '$1==u && $2=="local" {s+=$6} END {print s+0}' "$L.pd")
            no=$(awk -F'|' -v u="$u" '$1==u && $2=="OUT" {s+=$6} END {print s+0}' "$L.pd")
            top=$(awk -F'|' -v u="$u" '$1==u && $2=="local" {c[$3]+=$6} END {for (k in c) print c[k], k}' "$L.pd" | sort -rn | head -n 2 | awk '{printf "%s %s times; ", $2, $1}')
            outl=$(awk -F'|' -v u="$u" '$1==u && $2=="OUT" {printf "%s via %s %s (%s); ", $3, $4, $5, $6}' "$L.pd" | cut -c1-150)
            case "$u" in
                0|999|1001)
                    if [ "$no" -gt 0 ]; then warn "mail of uid $u $nm" "$nl stayed here; $no SENT OUT: $outl"
                    else ok "mail of uid $u $nm" "$nl stayed here (to $top), none sent out"; fi ;;
                *) info "mail of uid $u $nm" "$nl stayed here, $no sent out${outl:+: $outl}" ;;
            esac
        done
    fi
    { journalctl -u mariadb -u mysql --since 2026-11-01 --no-pager -o short-iso 2>/dev/null; cat /var/log/mysql/error.log 2>/dev/null; } \
        | sed -nE "s/^([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}).*ccess denied for user '([^']*)'@'([^']*)'.*/\1 \2|\3@\4/p" \
        | awk -F'|' '{c[$2]++; if (!($2 in f) || $1 < f[$2]) f[$2]=$1; if ($1 > l[$2]) l[$2]=$1} END {for (k in c) print k "|" c[k] "|" f[k] "|" l[k]}' | sort > "$L.db"
    if [ ! -s "$L.db" ]; then ok "refused database logins" "none"
    else
        while IFS='|' read -r k c f l; do
            case "$k" in
                root@localhost|postfix@localhost|dovecot@localhost|register@localhost|root@127.0.0.1|postfix@127.0.0.1|dovecot@127.0.0.1|register@127.0.0.1)
                    info "refused database login $k" "$c times, first $f, last $l (one of our accounts: a mistyped or old password?)" ;;
                *) warn "refused database login $k" "$c times, first $f, last $l (not one of our database accounts)" ;;
            esac
        done < "$L.db"
    fi
    rm -f "$L.pf" "$L.pd" "$L.db"
}

# ---------- welcome: Dovecot, what was changed in its configuration and whether every password format can log in
dove_cfg() {
    sec "Dovecot: changes to its configuration, and the login of each password format"
    if doveconf -n > "$L.dc" 2> "$L.dce"; then ok "Dovecot configuration" "valid (doveconf -n), version $(dovecot --version 2>/dev/null | cut -d' ' -f1)"
    else fail "Dovecot configuration" "$(head -n 1 "$L.dce" | dmask)"; fi
    x=$(zcat -f /var/log/apt/history.log* < /dev/null 2>/dev/null | awk '/^Start-Date:/ {d=$2" "$3} /^(Install|Upgrade|Remove|Purge):/ && /dovecot/ {sub(/:.*/, "", $1); print d, $1}' | sort -u | tr '\n' ';')
    info "apt: dovecot installed or changed" "${x:-not in the apt log}"
    PK=$(dpkg-query -W -f='${Package}\n' 'dovecot*' 2>/dev/null | tr '\n' ' ')
    : > "$L.mod"; [ -n "$PK" ] && dpkg --verify $PK 2>/dev/null | awk '{print $NF}' > "$L.mod"
    echo "   files of /etc/dovecot changed since 2026-11-01, newest first:"
    find /etc/dovecot -type f -newermt 2026-11-01 2>/dev/null | while read -r f; do printf '%s %s\n' "$(stat -c %Y "$f")" "$f"; done | sort -rn | while read -r t f; do
        if dpkg -S "$f" >/dev/null 2>&1; then if grep -qxF "$f" "$L.mod"; then o="package file, CHANGED by us"; else o="package file, as installed"; fi
        else o="not from a package (added by us)"; fi
        printf '          %s  %-50s %s\n' "$(date -d "@$t" '+%F %H:%M')" "$f" "$o"
    done
    echo "   who: sudo commands on Dovecot and on the accounts since 2026-11-01 (date, account, command):"
    journalctl _COMM=sudo --since 2026-11-01 --no-pager -o short-iso 2>/dev/null | grep 'COMMAND=' \
        | grep -iE 'dovecot|doveadm|doveconf|virtual_users|mailserver|/register' \
        | sed -E 's/^([0-9-]+)T([0-9:]{5})[^ ]* [^ ]+ sudo\[[0-9]+\]: *([^ ]+) : .*COMMAND=/\1 \2  \3  /' | dmask | cut -c1-140 | tail -n 20 | sed 's/^/          /'
    echo "   what: our backup copies against the files now:"
    for d in /root/dovecot-backup-* /root/fixes-backup-*; do
        [ -d "$d" ] || continue
        find "$d" -type f \( -path '*dovecot*' -o -name '*99-group4*' \) 2>/dev/null | while read -r b; do
            case "$b" in */dovecot-backup-*) cur=/etc/dovecot${b#$d} ;; *) cur=/$(basename "$b" | sed 's#_#/#g') ;; esac
            [ -f "$cur" ] || cur=$(find /etc/dovecot -name "$(basename "$cur")" 2>/dev/null | head -n 1)
            if [ -z "$cur" ] || [ ! -f "$cur" ]; then echo "          $b: the file it saved no longer exists"
            elif cmp -s "$b" "$cur"; then :
            else
                echo "          $cur differs from the copy $b ($(date -d "@$(stat -c %Y "$b")" '+%F %H:%M')):"
                diff "$b" "$cur" 2>/dev/null | grep -E '^[<>]' | dmask | cut -c1-120 | head -n 6 | sed 's/^/              /'
            fi
        done
    done
    echo "   the login as configured now (doveconf -n, passwords masked):"
    awk '/^(passdb|userdb)/ {f=1} f {print} f && /^}/ {f=0}' "$L.dc" | dmask | cut -c1-140 | sed 's/^/          /'
    x=$(grep -iE 'default_pass(word)?_scheme' "$L.dc" | tr -s ' ' | tr '\n' ' ')
    info "default password scheme" "${x:-not set: rows without a scheme prefix use the Dovecot default}"
    case " $(doveadm pw -l 2>/dev/null) " in *" BLF-CRYPT "*) ok "bcrypt (BLF-CRYPT) supported by Dovecot" "yes" ;; *) warn "bcrypt (BLF-CRYPT) supported by Dovecot" "not in 'doveadm pw -l'" ;; esac

    echo "   accounts: password format, creation, logins since 2026-11-24 (IMAP 993, refused, sending with login 587):"
    mariadb -N -B -D mailserver -e "SELECT email, active, IFNULL(created, '-'), CASE WHEN password LIKE '{SHA512-CRYPT}\$6\$rounds=%' THEN 'SHA512 form-1' WHEN password LIKE '{SHA512-CRYPT}%' THEN 'SHA512 admin' WHEN password LIKE '\$2y\$%' OR password LIKE '\$2b\$%' THEN 'bcrypt form-2' WHEN password = '!' OR password = '' OR password IS NULL THEN 'no password' ELSE 'other' END FROM virtual_users ORDER BY created" > "$L.acc" 2>/dev/null
    J=$(journalctl --since 2026-11-24 --no-pager -o short-iso 2>/dev/null)
    # an IMAP session of an account exists only after a successful login: "imap(<account>)<...>: Logged out|Disconnected"
    # (the same in Dovecot 2.3 and 2.4, whose login line changed), plus the login line of 2.3 ("Login: user=<...>")
    { echo "$J" | grep -E ' imap\([^)]+@[^)]+\)' | grep -E ': (Logged out|Disconnected)' | sed -E 's/^([0-9-]+T[0-9:]{5}).* imap\(([^)]+)\).*/\2 \1/'
      echo "$J" | grep -E 'imap-login: Login: user=<' | sed -E 's/^([0-9-]+T[0-9:]{5}).*Login: user=<([^>]+)>.*/\2 \1/'; } | sort -k2 > "$L.ok"
    echo "$J" | grep -E 'auth failed' | grep -oE 'user=<[^>]+>' | sed -E 's/user=<(.*)>/\1/' > "$L.ko"
    echo "$J" | grep -oE 'sasl_username=[^ ,]+' | cut -d= -f2 > "$L.sm"
    printf '          %-30s %-6s %-19s %-14s %-7s %-7s %-6s %s\n' account active created format IMAP-OK refused 587-OK "last IMAP login"
    while IFS="$(printf '\t')" read -r e a c f; do
        [ -n "$e" ] || continue
        printf '          %-30s %-6s %-19s %-14s %-7s %-7s %-6s %s\n' "$e" "$a" "$c" "$f" "$(grep -c "^$e " "$L.ok")" "$(grep -cxF "$e" "$L.ko")" "$(grep -cxF "$e" "$L.sm")" "$(grep "^$e " "$L.ok" | tail -n 1 | cut -d' ' -f2 | tr T ' ')"
    done < "$L.acc"
    nb=$(awk -F'\t' '$4=="bcrypt form-2"' "$L.acc" | grep -c .); nbok=0
    for e in $(awk -F'\t' '$4=="bcrypt form-2" {print $1}' "$L.acc"); do { grep -q "^$e " "$L.ok" || grep -qxF "$e" "$L.sm"; } && nbok=$((nbok + 1)); done
    if [ "$nb" -gt 0 ]; then
        if [ "$nbok" -gt 0 ]; then ok "accounts with bcrypt passwords (form-2)" "$nbok of $nb logged in at least once (IMAP or sending with login): the format works"
        else warn "accounts with bcrypt passwords (form-2)" "none of the $nb ever logged in (IMAP or 587): test one with 'sudo doveadm auth test <address>'"; fi
    fi
    rm -f "$L.dc" "$L.dce" "$L.mod" "$L.acc" "$L.ok" "$L.ko" "$L.sm"
}

# ---------- welcome and ns1: the agent side of the automatic blocking (Wazuh active response, firewall-drop)
ar_agent() {
    sec "automatic blocking on this machine (Wazuh active response)"
    if command -v iptables >/dev/null 2>&1; then ok "iptables (used by firewall-drop)" "$(command -v iptables)"
    elif [ "$M" = welcome ]; then fail "iptables (used by firewall-drop)" "missing: Wazuh cannot block anyone here (apt install iptables)"
    else warn "iptables (used by firewall-drop)" "missing: SSH attacks on $M cannot be blocked (apt install iptables)"; fi
    if pgrep -x wazuh-execd >/dev/null 2>&1; then ok "wazuh-execd (runs the blocks)" "running"; else fail "wazuh-execd (runs the blocks)" "not running"; fi
    x=$(iptables -S INPUT 2>/dev/null | sed -n 's/^-A INPUT -s \([^ ]*\) -j DROP$/\1/p' | tr '\n' ' ')
    info "addresses blocked now" "${x:-none}"
    n=$(grep -h '"command":"add"' /var/ossec/logs/active-responses.log 2>/dev/null | grep -c 'firewall-drop')
    x=$(grep -h '"command":"add"' /var/ossec/logs/active-responses.log 2>/dev/null | grep 'firewall-drop' | tail -n 1 | grep -oE '^[0-9/]+ [0-9:]+|"srcip":"[^"]+"' | tr '\n' ' ')
    info "blocks done by firewall-drop" "${n:-0}${x:+, last: $x}"
}

# ---------- Wazuh agent (welcome, ns1)
agent() {
    sec "Wazuh agent (to the SIEM $SIEM)"
    v=$(dpkg-query -W -f='${Status}|${Version}\n' wazuh-agent 2>/dev/null | awk -F'|' '$1 ~ / installed$/ {print $2}')
    if [ -z "$v" ]; then fail "Wazuh agent" "not installed (state_$M.sh, step 'Wazuh agent')"; return; fi
    ok "Wazuh agent installed" "version $v"
    svc wazuh-agent
    st=$(sed -n "s/^status='\([a-z]*\)'.*/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null | head -n 1)
    ka=$(sed -n "s/^last_keepalive='\([^']*\)'.*/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null | head -n 1)
    if [ "$st" = connected ]; then ok "agent connected" "last keepalive $ka"; else fail "agent connected" "state: ${st:-unknown}"; fi
    x=$(sed -n 's/.*<address>\([^<]*\)<\/address>.*/\1/p' /var/ossec/etc/ossec.conf 2>/dev/null | head -n 1)
    if [ "$x" = "$SIEM" ]; then ok "SIEM address in ossec.conf" "$x"; else fail "SIEM address in ossec.conf" "${x:-none} (expected $SIEM)"; fi
    r1=no; r2=no; tcp "$SIEM" 1514 && r1=yes; tcp "$SIEM" 1515 && r2=yes
    if [ "$r1$r2" = yesyes ]; then ok "SIEM reachable on TCP 1514 / 1515" "yes / yes"
    else fail "SIEM reachable on TCP 1514 / 1515" "$r1 / $r2 (pfSense rule DMZ -> $SIEM)"; fi
    x=$(grep "^$(date +%Y/%m/%d)" /var/ossec/logs/ossec.log 2>/dev/null | grep -E ' (ERROR|CRITICAL):')
    if [ -z "$x" ]; then ok "errors of the agent today" "none"
    else warn "errors of the agent today" "$(echo "$x" | grep -c .), last: $(echo "$x" | tail -n 1 | cut -c1-90)"; fi
    if [ "$M" = welcome ]; then
        EVE=/var/log/suricata/eve.json
        if grep -qsF "$EVE" /var/ossec/etc/ossec.conf /var/ossec/etc/shared/agent.conf; then
            if grep -qF "Analyzing file: '$EVE'" /var/ossec/logs/ossec.log 2>/dev/null; then ok "Suricata alerts to the SIEM" "$EVE read by the agent"
            else warn "Suricata alerts to the SIEM" "$EVE configured, but the agent has not opened it yet"; fi
        else warn "Suricata alerts to the SIEM" "$EVE not read yet (agent.conf on the SIEM)"; fi
    fi
}

# ---------- welcome
welcome() {
    sec "services of welcome"
    svc nginx postfix dovecot mariadb suricata
    x=$(systemctl list-units --type=service --all --no-legend --plain 'php*-fpm.service' 2>/dev/null | awk '{print $1}' | head -n 1)
    if [ -n "$x" ]; then svc "${x%.service}"; else warn "PHP (registration form)" "no php-fpm service"; fi
    ports 25 80 443 587 993
    for p in 3306 143 110; do if net_listen "$p"; then fail "port $p" "open on the network (must be closed or local only)"; else ok "port $p" "not on the network"; fi; done

    sec "configurations"
    if nginx -t >/dev/null 2>&1; then ok "nginx" "valid (nginx -t)"; else fail "nginx" "$(nginx -t 2>&1 | tail -n 1)"; fi
    x=$(postfix check 2>&1 | head -n 2 | tr '\n' ' '); if [ -z "$x" ]; then ok "postfix" "valid (postfix check)"; else warn "postfix check" "$x"; fi
    if doveconf -n >/dev/null 2>&1; then ok "dovecot" "valid (doveconf -n)"; else fail "dovecot" "$(doveconf -n 2>&1 | head -n 1)"; fi
    x=$(postconf -h mynetworks 2>/dev/null); case "$x" in *10.*|*0.0.0.0*|*192.168.*|*172.*) fail "postfix mynetworks" "$x (open relay risk)" ;; *) ok "postfix mynetworks" "${x:-?}" ;; esac

    sec "web"
    x=$(curl -sk -o /dev/null -m 8 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/)
    if [ "$x" = 200 ]; then ok "page over HTTPS (local)" "200"; else fail "page over HTTPS (local)" "${x:-no answer}"; fi
    x=$(curl -sk -o /dev/null -m 8 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/register/)
    case "$x" in 200|30[0-9]) ok "registration form /register/" "$x" ;; *) warn "registration form /register/" "${x:-no answer}" ;; esac
    f=/etc/ssl/group4/group4-fullchain.pem; [ -f "$f" ] || f=/etc/ssl/group4/group4.crt
    if [ -f "$f" ]; then
        end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2); dl=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
        if [ "$dl" -gt 30 ]; then ok "course certificate" "valid until $end ($dl days)"; else warn "course certificate" "expires in $dl days"; fi
    else fail "course certificate" "not found in /etc/ssl/group4"; fi

    sec "mail"
    for p in 25 587; do
        if echo QUIT | timeout 8 openssl s_client -starttls smtp -connect 127.0.0.1:$p -brief 2>&1 | tls_ok; then ok "TLS on $p (STARTTLS)" "handshake OK"
        else fail "TLS on $p (STARTTLS)" "no TLS handshake"; fi
    done
    if echo | timeout 8 openssl s_client -connect 127.0.0.1:993 -brief 2>&1 | tls_ok; then ok "TLS on 993 (IMAPS)" "handshake OK"; else fail "TLS on 993 (IMAPS)" "no TLS handshake"; fi
    if [ -S /var/spool/postfix/private/auth ]; then ok "Dovecot login socket for Postfix (587)" "present"; else fail "Dovecot login socket for Postfix (587)" "missing: logins on 587 fail"; fi
    for q in "postmaster@group4.umons mysql:/etc/postfix/mysql-virtual-alias-maps.cf alias" "calogero@group4.umons mysql:/etc/postfix/mysql-virtual-mailbox-maps.cf mailbox"; do
        set -- $q
        if [ -f "${2#mysql:}" ]; then
            x=$(postmap -q "$1" "$2" 2>&1 | head -n 1)
            if [ -n "$x" ] && ! echo "$x" | grep -qiE 'warning|error|fatal'; then ok "database lookup ($3 $1)" "$x"
            else fail "database lookup ($3 $1)" "${x:-no answer}: Postfix cannot read MariaDB"; fi
        else warn "database lookup ($3)" "${2#mysql:} not found"; fi
    done
    x=$(postqueue -p 2>/dev/null | tail -n 1)
    case "$x" in *empty*) ok "mail queue" "empty" ;; *) n=$(echo "$x" | grep -oE '[0-9]+ Request' | grep -oE '[0-9]+'); if [ "${n:-0}" -gt 20 ]; then warn "mail queue" "$x"; else info "mail queue" "${x:-not readable}"; fi ;; esac
    info "mail in the last 24 h" "delivered here $(journalctl -t postfix/virtual --since -24h --no-pager 2>/dev/null | grep -c 'status=sent'), sent out $(journalctl -t postfix/smtp --since -24h --no-pager 2>/dev/null | grep -c 'status=sent'), refused $(journalctl -t postfix/smtpd --since -24h --no-pager 2>/dev/null | grep -c 'NOQUEUE: reject')"
    x=$(journalctl --since -24h -p err --no-pager 2>/dev/null | grep -E 'postfix|dovecot|nginx|mariadb|php' | grep -vE 'Connection lost|SSL_accept|lost connection')
    if [ -z "$x" ]; then ok "errors of the services, 24 h" "none"; else warn "errors of the services, 24 h" "$(echo "$x" | grep -c .), last: $(echo "$x" | tail -n 1 | cut -c1-90)"; fi

    sec "Suricata (IDS)"
    SL=/var/log/suricata
    if pgrep -x suricata >/dev/null || pgrep -x Suricata-Main >/dev/null; then ok "Suricata running" "pid $(pgrep -x suricata | head -n 1)"; else fail "Suricata running" "no process"; fi
    IF=$(awk '/^af-packet:/ {f=1; next} f && /- interface:/ {print $3; exit}' /etc/suricata/suricata.yaml 2>/dev/null)
    if [ -n "$IF" ] && ip link show "$IF" >/dev/null 2>&1; then ok "watched network card" "$IF"; else fail "watched network card" "${IF:-none} not present on this VM"; fi
    F=$(ls -1t "$SL"/suricata.log* 2>/dev/null | tr '\n' ' '); x=
    [ -n "$F" ] && x=$(zcat -f $F < /dev/null 2>/dev/null | grep -m 1 'rules successfully loaded' | sed -nE 's/.* ([0-9]+) rules successfully loaded, ([0-9]+) rules failed.*/\1 loaded, \2 failed (last start)/p')
    if [ -z "$x" ]; then n=$(cat /var/lib/suricata/rules/*.rules 2>/dev/null | grep -cE '^(alert|drop|pass|reject)'); [ "$n" -gt 0 ] && x="$n rules in /var/lib/suricata/rules"; fi
    if [ -n "$x" ]; then ok "rules" "$x"; else warn "rules" "no rule file found in /var/lib/suricata/rules"; fi
    x=$(grep 'capture.kernel_packets' "$SL/stats.log" 2>/dev/null | tail -n 2 | awk -F'|' '{gsub(/ /, "", $3); print $3}' | tr '\n' ' ')
    set -- $x
    if [ $# -eq 2 ] && [ "$2" -gt "$1" ] 2>/dev/null; then ok "packets captured" "$2 (growing)"
    elif [ $# -ge 1 ]; then warn "packets captured" "not growing ($x)"; else info "packets captured" "stats.log not found"; fi
    a=$(age_min "$SL/eve.json")
    if [ -z "$a" ]; then fail "eve.json (events)" "missing"; elif [ "$a" -le 10 ]; then ok "eve.json (events)" "written $a min ago"; else warn "eve.json (events)" "last written $a min ago"; fi
    T=$(date +%m/%d/%Y)
    n=$(grep -c "^$T" "$SL/fast.log" 2>/dev/null); info "alerts today (fast.log)" "${n:-0}"
    grep "^$T" "$SL/fast.log" 2>/dev/null | sed -nE 's/.*\[\*\*\] \[[0-9:]+\] (.*) \[\*\*\].*/\1/p' | sort | uniq -c | sort -rn | head -n 3 | sed 's/^ */          /'

    agent
    ar_agent
    cust_open
    dove_cfg
}

# ---------- ns1
ns1() {
    sec "DNS (BIND)"
    svc named
    ports 53
    if named-checkconf -z >/dev/null 2>&1; then ok "configuration and zones" "valid (named-checkconf -z)"
    else fail "configuration and zones" "$(named-checkconf -z 2>&1 | grep -v 'loaded serial' | head -n 1)"; fi
    x=$(dig +short @127.0.0.1 welcome.group4.umons A 2>/dev/null | head -n 1)
    if [ "$x" = "$PUB" ]; then ok "welcome.group4.umons" "$x"; else fail "welcome.group4.umons" "${x:-no answer} (expected $PUB)"; fi
    x=$(dig +short @127.0.0.1 group4.umons MX 2>/dev/null | tr '\n' ' ')
    case "$x" in *mail.group4.umons.*) ok "MX of group4.umons" "$x" ;; *) fail "MX of group4.umons" "${x:-none}" ;; esac
    x=$(dig +short @127.0.0.1 -x 10.4.2.11 2>/dev/null | head -n 1)
    if [ "$x" = mail.group4.umons. ]; then ok "reverse of 10.4.2.11" "$x"; else warn "reverse of 10.4.2.11" "${x:-none}"; fi
    x=$(dig +short @127.0.0.1 welcome.group7.umons 2>/dev/null | head -n 1)
    if [ -n "$x" ]; then ok "names of the other groups" "welcome.group7.umons -> $x"; else warn "names of the other groups" "welcome.group7.umons not resolved"; fi
    x=$(dig +short @127.0.0.1 deb.debian.org 2>/dev/null | tail -n 1)
    if [ -n "$x" ]; then ok "Internet names (forwarder)" "deb.debian.org -> $x"; else warn "Internet names (forwarder)" "deb.debian.org not resolved"; fi
    info "serial of the zone" "$(dig +short @127.0.0.1 group4.umons SOA 2>/dev/null | awk '{print $3}')"
    agent
    ar_agent
}

# ---------- SIEM
siem() {
    sec "Wazuh server"
    svc wazuh-indexer wazuh-manager wazuh-dashboard filebeat
    ports 443 1514 1515 9200 55000
    x=$(df -P / | awk 'NR==2 {sub("%","",$5); print $5}')
    if [ "$x" -ge 90 ]; then fail "disk / (indexer)" "$x% used: above 90% the indexer stops writing"; elif [ "$x" -ge 80 ]; then warn "disk / (indexer)" "$x% used"; else ok "disk / (indexer)" "$x% used"; fi
    x=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://127.0.0.1/)
    case "$x" in 200|302) ok "dashboard (443)" "answers ($x)" ;; *) fail "dashboard (443)" "${x:-no answer}" ;; esac
    x=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://127.0.0.1:9200/)
    case "$x" in 200|401) ok "indexer (9200)" "answers ($x, login required)" ;; *) fail "indexer (9200)" "${x:-no answer}" ;; esac
    x=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://127.0.0.1:55000/)
    case "$x" in 200|401) ok "API (55000)" "answers ($x, login required)" ;; *) fail "API (55000)" "${x:-no answer}" ;; esac
    if command -v filebeat >/dev/null 2>&1; then
        x=$(filebeat test output 2>&1)
        if echo "$x" | grep -q 'talk to server... OK'; then ok "Filebeat -> indexer" "talk to server OK"
        else fail "Filebeat -> indexer" "$(echo "$x" | grep -iE 'error|fail' | head -n 1 | cut -c1-90)"; fi
    fi
    x=$(grep "^$(date +%Y/%m/%d)" /var/ossec/logs/ossec.log 2>/dev/null | grep -E ' (ERROR|CRITICAL):')
    if [ -z "$x" ]; then ok "errors of the manager today" "none"
    else warn "errors of the manager today" "$(echo "$x" | grep -c .), last: $(echo "$x" | tail -n 1 | cut -c1-90)"; fi
    if listening 22; then warn "SSH on the SIEM" "port 22 open (it was turned off on 2026-12-05)"; else ok "SSH on the SIEM" "off"; fi

    sec "agents and alerts"
    AC=$(/var/ossec/bin/agent_control -l 2>/dev/null)
    for a in welcome ns1; do
        x=$(echo "$AC" | awk -F', ' -v n="Name: $a" 'index($0, n",") {print $NF}' | head -n 1)
        case "$x" in Active) ok "agent $a" "Active" ;; '') fail "agent $a" "not registered" ;; *) fail "agent $a" "$x" ;; esac
    done
    x=$(echo "$AC" | grep -E '^ +ID:' | grep -vE 'Name: (welcome|ns1),|ID: 000' | sed 's/^ *//' | tr '\n' ';')
    [ -n "$x" ] && warn "other agents" "$x"
    AJ=/var/ossec/logs/alerts/alerts.json
    a=$(age_min "$AJ"); info "alerts.json" "last written ${a:-?} min ago, $(grep -c . "$AJ" 2>/dev/null) alerts today"
    x=$(grep -oE '"agent":\{"id":"[0-9]+","name":"[^"]+"' "$AJ" 2>/dev/null | sed -E 's/.*"name":"//; s/"$//' | sort | uniq -c | awk '{printf "%s %s; ", $2, $1}')
    info "alerts today by machine" "${x:-none}"
    x=$(grep -h 'Suricata: Alert' "$AJ" 2>/dev/null | grep -oE '"agent":\{"id":"[0-9]+","name":"[^"]+"' | sed -E 's/.*"name":"//; s/"$//' | sort | uniq -c | awk '{printf "%s %s; ", $2, $1}')
    if [ -n "$x" ]; then ok "Suricata alerts received today" "$x"; else warn "Suricata alerts received today" "none (eve.json of welcome not read yet, or no alert today)"; fi
    x=$(grep -h 'Suricata: Alert' "$AJ" 2>/dev/null | tail -n 1 | sed -nE 's/^\{"timestamp":"([^"]{19})[^"]*".*"description":"Suricata: Alert - ([^"]*)".*/\1 \2/p' | cut -c1-100)
    [ -n "$x" ] && info "last Suricata alert (time of the SIEM)" "$x"

    sec "configuration sent to the agents (agent.conf of the group default)"
    AG=/var/ossec/etc/shared/default/agent.conf
    if [ -f "$AG" ]; then
        if [ -x /var/ossec/bin/verify-agent-conf ]; then
            x=$(/var/ossec/bin/verify-agent-conf -f "$AG" 2>&1)
            if echo "$x" | grep -qE 'ERROR|CRITICAL'; then fail "agent.conf syntax" "$(echo "$x" | grep -E 'ERROR|CRITICAL' | head -n 1 | cut -c1-100)"
            else ok "agent.conf syntax" "valid (verify-agent-conf)"; fi
        fi
        if grep -qF '/var/log/suricata/eve.json' "$AG"; then ok "agent.conf: Suricata alerts (eve.json)" "read"; else warn "agent.conf: Suricata alerts (eve.json)" "missing"; fi
        if grep -q '<log_format>journald</log_format>' "$AG"; then ok "agent.conf: system journal" "read (SSH, sudo, Postfix, Dovecot, BIND)"; else warn "agent.conf: system journal" "not read"; fi
        grep -qF '/var/log/nginx/mail.log' "$AG" && warn "agent.conf: /var/log/nginx/mail.log" "this file does not exist: remove its block"
        f=$(sed -n 's/.*<frequency>\([0-9]*\)<\/frequency>.*/\1/p' "$AG" | head -n 1)
        if [ -n "$f" ]; then if [ "$f" -lt 1800 ]; then warn "agent.conf: full scan of the files" "every $f s: heavy for welcome (3600 suggested)"; else ok "agent.conf: full scan of the files" "every $f s"; fi; fi
        if grep -qE '/root *, *\.ssh' "$AG"; then warn "agent.conf: file monitoring" "'/root,.ssh' must be '/root/.ssh'"
        elif grep -qF '/root/.ssh' "$AG"; then ok "agent.conf: file monitoring of /root/.ssh" "present"; fi
    else
        warn "agent.conf of the group default" "not found"
    fi

    sec "automatic blocking (active response, the online mitigation of the project statement)"
    MO=/var/ossec/etc/ossec.conf
    AR=$(nocom "$MO" | tr -d '\n\r\t' | sed 's/<active-response>/\n&/g' | sed -n 's/^\(<active-response>.*<\/active-response>\).*/\1/p' | grep '<command>' | grep -v '<disabled> *yes *</disabled>')
    if [ -z "$AR" ]; then warn "active response" "none configured: attacks are detected, but nothing is blocked"
    else
        echo "$AR" | while read -r b; do
            c=$(echo "$b" | sed -n 's/.*<command> *\([^< ]*\) *<\/command>.*/\1/p')
            r=$(echo "$b" | sed -n 's/.*<rules_id> *\([^<]*\)<\/rules_id>.*/\1/p')
            g=$(echo "$b" | sed -n 's/.*<rules_group> *\([^<]*\)<\/rules_group>.*/\1/p')
            t=$(echo "$b" | sed -n 's/.*<timeout> *\([^<]*\)<\/timeout>.*/\1/p')
            lo=$(echo "$b" | sed -n 's/.*<location> *\([^<]*\)<\/location>.*/\1/p')
            ok "active response $c" "on ${lo:-?}, rules ${r:-}${g:+ groups $g}, blocked for ${t:-?} s"
        done
    fi
    WL=$(nocom "$MO" | grep -o '<white_list>[^<]*</white_list>' | sed 's/<[^>]*>//g' | tr '\n' ' ')
    info "addresses never blocked (white_list)" "${WL:-none}"
    if [ -n "$AR" ]; then case " $WL " in *" 10.4.2.0/24 "*) ;; *) warn "white_list" "the DMZ 10.4.2.0/24 is missing: pfSense could be blocked when it forwards our own clients" ;; esac; fi
    x=$(grep -cE '"id":"(601|651)"' "$AJ" 2>/dev/null); y=$(grep -cE '"id":"(602|652)"' "$AJ" 2>/dev/null)
    info "blocks / unblocks today (rules 651 / 652)" "${x:-0} / ${y:-0}"
    x=$(grep -hE '"id":"(601|651)"' "$AJ" 2>/dev/null | tail -n 1 | grep -oE '^\{"timestamp":"[^"]{19}|"srcip":"[^"]+"|"name":"(welcome|ns1)"' | sed 's/^{"timestamp":"//' | tr '\n' ' ')
    [ -n "$x" ] && info "last block (time of the SIEM)" "$x"

    sec "pfSense: changes made from this SIEM (summaries on the Desktop)"
    PW=
    for f in "$DESK"/disinfection-*-siem.txt; do
        [ -f "$f" ] || continue
        d=$(basename "$f" | sed -nE 's/disinfection-([0-9-]+)_([0-9]{2})([0-9]{2}).*/\1 \2:\3/p')
        x=$(grep -E '^pfSense: ' "$f" | sed "s/  */ /g; s/^/$d /")
        [ -n "$x" ] && PW="$PW$x
"
    done
    if [ -z "$(echo "$PW" | grep .)" ]; then info "pfSense changes from this SIEM" "no summary with pfSense steps on $DESK"
    else
        echo "$PW" | grep . | cut -c1-140 | sed 's/^/          /'
        if echo "$PW" | grep -q 'password of admin changed'; then ok "pfSense admin password (W36)" "changed on $(echo "$PW" | grep 'password of admin changed' | tail -n 1 | cut -c1-16)"
        elif echo "$PW" | grep -q 'password of admin'; then warn "pfSense admin password (W36)" "not changed by our runs ($(echo "$PW" | grep 'password of admin' | tail -n 1 | cut -c18-90)); ignore if changed by hand"
        fi
    fi
}

# ---------- test and test-2 (Employee 1 and 2): our services as a customer sees them
client() {
    sec "our services seen by a customer"
    x=$(curl -s -o /dev/null -m 10 -w '%{http_code}' https://welcome.group4.umons/)
    if [ "$x" = 200 ]; then ok "page https://welcome.group4.umons" "200, certificate trusted"
    else
        y=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' https://welcome.group4.umons/)
        if [ "$y" = 200 ]; then warn "page https://welcome.group4.umons" "200, but the course CA is not trusted by this system"
        else fail "page https://welcome.group4.umons" "${y:-no answer}"; fi
    fi
    x=$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://welcome.group4.umons/)
    if [ "$x" = 000 ]; then ok "port 80 from here" "no answer (HTTPS only, as decided)"; else warn "port 80 from here" "answers ($x)"; fi
    x=$(timeout 8 bash -c 'exec 3<>/dev/tcp/mail.group4.umons/25; head -n 1 <&3' 2>/dev/null | tr -d '\r')
    case "$x" in 220*) ok "SMTP 25 (mail between providers)" "$x" ;; *) fail "SMTP 25 (mail between providers)" "${x:-no answer}" ;; esac
    if echo QUIT | timeout 8 openssl s_client -starttls smtp -connect mail.group4.umons:587 -servername mail.group4.umons -brief 2>&1 | tls_ok; then ok "SMTP 587 with TLS (sending)" "handshake OK"
    else fail "SMTP 587 with TLS (sending)" "no TLS handshake"; fi
    if echo | timeout 8 openssl s_client -connect mail.group4.umons:993 -servername mail.group4.umons -brief 2>&1 | tls_ok; then ok "IMAPS 993 (reading)" "handshake OK"
    else fail "IMAPS 993 (reading)" "no TLS handshake"; fi

    sec "our providers"
    for g in group7 group8; do
        x=$(curl -sk -o /dev/null -m 8 -w '%{http_code}' "https://welcome.$g.umons/"); [ "$x" = 000 ] && x=$(curl -s -o /dev/null -m 8 -w '%{http_code}' "http://welcome.$g.umons/")
        case "$x" in 2*|3*) ok "page of $g" "answers ($x)" ;; *) warn "page of $g" "${x:-no answer}" ;; esac
    done
    if [ "$M" = test2 ]; then
        if systemctl is-active avahi-daemon >/dev/null 2>&1; then warn "avahi-daemon (mDNS, port 5353)" "running on a VM outside the firewall: it can be turned off"
        else ok "avahi-daemon (mDNS, port 5353)" "off"; fi
    fi
}

main() {
    echo "== CHECK of $M ($H, $(echo $IPS)) - $(date '+%F %T') - read-only"
    common
    case "$M" in welcome) welcome ;; ns1) ns1 ;; siem) siem ;; test|test2) client ;; esac
    nOK=$(grep -c '^OK' "$L"); nW=$(grep -c '^WARN' "$L"); nF=$(grep -c '^FAIL' "$L")
    echo
    echo "================ SUMMARY: $M, $(date '+%F %T'): $nOK OK, $nW WARN, $nF FAIL ================"
    if [ "$nF" -eq 0 ]; then echo "=> NOTHING BROKEN (no FAIL)."
    else echo "=> SOMETHING IS BROKEN:"; grep '^FAIL' "$L" | sed 's/^FAIL /     - /'; fi
    if [ "$nW" -gt 0 ]; then echo "   To look at (WARN):"; grep '^WARN' "$L" | sed 's/^WARN /     - /'; fi
    echo "   Report: $OUT"
}
main 2>&1 | tee "$OUT"
[ "$DESK" != /root ] && chown "$U" "$OUT" 2>/dev/null
rm -f "$L"
case "$0" in /tmp/*|check.sh|./check.sh) [ "$(pwd)" = /tmp ] || [ "${0#/tmp/}" != "$0" ] && rm -f "$0" ;; esac
