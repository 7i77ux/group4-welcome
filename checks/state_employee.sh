#!/bin/sh
# DISINFECTION of one VM after the attack found on 2026-12-02. This copy is for the machine in PROFILE (below).
# What the attacker left (INVESTIGATION_2026-12-02.md, DOCUMENTATION 7.3 and 10.31): copies of ice running as root,
# the account mother (used by ice to enter by SSH and become root with sudo), the backdoor account aptusr,
# /usr/bin/renicer (cron 01:45: aptusr and the SSH configuration put back), /usr/bin/resizer (cron 01:15: attacker key
# for root), /usr/bin/regreat (test-2: poweroff every hour at :42), /etc/ssh/sshd_config replaced or empty.
# It CHANGES the system, one step at a time: for each step it shows what it found, why the step is needed and the
# exact commands, then asks [y/N]; N or Enter skips the step. Nothing is deleted: the attacker's files go into
# /root/quarantine-<date>-<machine>/ (root only, MANIFEST with sha256 and original path), every file we change is
# copied first into /root/fixes-backup-<date>-disinfection/. The whole session (questions, answers, outputs, times)
# is recorded with script(1) in /root/disinfection-<date>-<machine>.log; the state before and after and the result of
# each step also go into a summary on the Desktop of the user who ran sudo (or in that user's home folder).
# A complete read-only check of the machine runs before and after the cleaning (services, ports, TLS, SSH, accounts,
# integrity of the system programs, Suricata alerts; on welcome also: was customer data read by the attacker?).
# Run it again later (the next morning after 02:05): every step must say "nothing to do".
# On welcome and ns1 it also offers the Wazuh agent (logs, file changes and, on welcome, the alerts of Suricata go to
# the SIEM 10.4.1.5); on the SIEM it offers the pfSense rule that lets the agents of the DMZ reach it (TCP 1514-1515).
# Same code in state_welcome.sh, state_ns1.sh, state_test.sh, state_test2.sh, state_siem.sh, state_employee.sh:
# only PROFILE changes.
# Run it as root on the right VM, for example on welcome:
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_welcome.sh && sha256sum state_welcome.sh && sudo sh state_welcome.sh
# Step-by-step explanation: DISINFECTION_2026-12-05.md in the team documentation.
PROFILE=employee
set -u
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
umask 077
# outputs in English whatever the language of the VM (chage, passwd, ps are read by the script)
LC_ALL=C; LANG=C; export LC_ALL LANG
DATE=${DISINFECT_DATE:-$(date +%F_%H%M%S)}

# ---------- record the whole session (questions, answers, outputs) with script(1)
if [ "${DISINFECT_LOGGED:-}" != 1 ]; then
    LOG=/root/disinfection-$DATE-$PROFILE.log
    if command -v script >/dev/null 2>&1; then
        echo "Recording the whole session in $LOG"
        DISINFECT_LOGGED=1 DISINFECT_LOG=$LOG DISINFECT_DATE=$DATE script -q -f -e -c "sh '$0'" "$LOG"
        rc=$?
        echo
        echo "Session recorded in $LOG ($(wc -c < "$LOG") bytes, sha256 $(sha256sum "$LOG" | cut -c1-16)...)."
        echo "To read it again: sudo less -R $LOG"
        exit $rc
    fi
    echo "script(1) not found: the session is not recorded, only the summary is written."
fi
LOG=${DISINFECT_LOG:-none}

# ---------- what we know about each machine (checks of 2026-12-02 and 2026-12-04)
P_HOST=; P_IP=; P_MAC=
case "$PROFILE" in
    welcome) P_HOST=welcome; P_IP=10.4.2.11
             P_SEEN="ice 4 copies (from 11-18 and 11-29), 3 cron lines of ice, renicer 2, resizer 2, aptusr, key walid, sshd_config 0 bytes" ;;
    ns1)     P_HOST=ns1; P_IP=10.4.2.10
             P_SEEN="ice 4 copies, 104 cron lines of ice, renicer 2, resizer 2, aptusr, key walid, sshd_config 0 bytes" ;;
    test)    P_IP=10.4.1.10; P_MAC=bc:24:11:60:a5:ef
             P_SEEN="ice (5 cron lines, ice2.py since 11-04), renicer 2, resizer 2, aptusr, key walid, sshd_config 0 bytes; sender = test user of the mail (kept)" ;;
    test2)   P_IP=10.4.255.20; P_MAC=bc:24:11:cd:27:c1
             P_SEEN="ice 2 copies, 3 cron lines of ice, renicer 2, resizer 2, regreat 6 (poweroff at :42), aptusr, key walid, sshd_config of the attacker (3425 bytes); receiver = test user of the mail (kept)" ;;
    siem)    P_IP=10.4.1.5; P_MAC=bc:24:11:08:d2:52
             P_SEEN="(12-04) no ice and no backdoor; mother (uid 800, sudo) with 90 SSH logins in 14 days; SSH on with passwords; static 10.4.1.5 since 12-05" ;;
    employee) P_SEEN="never checked (Employee, LAN): if it comes from a course template it may have mother and ice like test" ;;
    *)       echo "Unknown PROFILE '$PROFILE'."; exit 1 ;;
esac

# ---------- what the attack is made of
# cron lines and files of the attack (ERE); processes: every word has a [x] so that pkill/grep never match themselves
KP='/usr/local/bin/ice[^ ]*\.py|/tmp/(ice|next)[^ ]*\.py|/tmp/poiuytre|/usr/bin/(renicer|resizer|regreat)'
PP='[p]ython3? /usr/local/bin/[i]ce|[p]ython3? /tmp/[i]ce|[p]ython3? /tmp/[n]ext|[p]oiuytre|/usr/bin/[r]enicer|/usr/bin/[r]esizer|/usr/bin/[r]egreat|[s]afeupdate\.umons|10\.222\.0\.[8]6|[s]sh .*[m]other@'
KF="/usr/local/bin/ice.py /usr/local/bin/ice2.py /usr/bin/renicer /usr/bin/resizer /usr/bin/regreat /tmp/ice.py /tmp/ice2.py /tmp/next.py /tmp/poiuytre /tmp/poiuytree /tmp/22_cfg /tmp/.superfun /tmp/.test"
LOCKS="/tmp/.isice /tmp/.isice2"
DEF=/usr/share/openssh/sshd_config
DROPIN=/etc/ssh/sshd_config.d/00-group4.conf

# ---------- helpers
T() { date +%H:%M:%S; }
p() { printf '   %-38s %s\n' "$1" "$2"; }
N=0
step() { N=$((N+1)); echo; echo "== [$(T)] Step $N: $1"; }
why() { echo "$1" | fold -s -w 108 | sed '1s/^/   Why: /; 2,$s/^/        /'; }
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
run() {
    printf '   [%s] # %s\n' "$(T)" "$1"
    sh -c "$1" < /dev/null > "$W/out" 2>&1; rc=$?
    [ -s "$W/out" ] && sed 's/^/       /' "$W/out"
    [ "$rc" -eq 0 ] || echo "       (exit code $rc)"
    return "$rc"
}
res() { printf '%-44s %s\n' "$1" "$2" >> "$W/results"; echo "   RESULT: $2"; }
cnt() { c=$(grep -c "$@" 2>/dev/null); echo "${c:-0}"; }
isadmin() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|admin|wheel'; }
acc() {
    getent passwd "$1" >/dev/null 2>&1 || { echo "absent"; return; }
    s=$(passwd -S "$1" 2>/dev/null | awk '{print $2}')
    e=$(chage -l "$1" 2>/dev/null | awk -F': ' '/Account expires/ {print $2}')
    a=no; isadmin "$1" && a=YES
    echo "uid $(id -u "$1"), password $s, expires $e, admin $a"
}
locked() {
    [ "$(passwd -S "$1" 2>/dev/null | awk '{print $2}')" = L ] || return 1
    chage -l "$1" 2>/dev/null | grep -q 'Account expires.*: never' && return 1
    isadmin "$1" && return 1
    return 0
}
noimm() {
    for f in "$@"; do
        [ -e "$f" ] || continue
        if lsattr -d "$f" 2>/dev/null | cut -d' ' -f1 | grep -q '[ia]'; then
            echo "   $f has the immutable or append-only flag (chattr): removing it first"; chattr -i -a "$f"
        fi
    done
}
flat() { echo "${1#/}" | tr '/' '_'; }
finfo() {
    case "$1" in
        *superfun*) h="sha256 not shown (it holds a secret word; full sha256 in the MANIFEST of root)" ;;
        *) h="sha256 $(sha256sum "$1" | cut -c1-16)" ;;
    esac
    echo "$(stat -c '%s bytes, %y' "$1" | cut -d. -f1), $(file -b "$1" 2>/dev/null | cut -c1-28), $h"
}
procs() { ps -eo pid=,stat=,user=,lstart=,args= 2>/dev/null | awk '$2 !~ /^Z/' | grep -E "$PP" | grep -v "^ *$$ "; }
zombies() { ps -eo stat=,comm= 2>/dev/null | awk '$1 ~ /^Z/ && $2 ~ /poiuytre|expect|ssh/' | wc -l; }
keyfiles() { ls -d /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys* 2>/dev/null; }
walid_hits() { n=0; for f in $(keyfiles); do c=$(cnt 'walid@group9\.umons' "$f"); n=$((n + c)); done; echo "$n"; }
root_keys() { if [ -s /root/.ssh/authorized_keys ]; then cnt -E '^[^#]*(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys; else echo 0; fi; }
ucron_hits() { n=0; for f in /var/spool/cron/crontabs/*; do [ -f "$f" ] || continue; c=$(cnt -E "$KP" "$f"); n=$((n + c)); done; echo "$n"; }
cronfiles_hits() { grep -lE "$KP" /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null; }
other_cron() { grep -nvE "^[[:space:]]*(#|\$)|^[A-Za-z_]+=|run-parts|$KP" /etc/crontab 2>/dev/null; }
files_present() { n=0; for f in $KF; do [ -e "$f" ] && n=$((n + 1)); done; echo "$n"; }
mlog() { c=$(journalctl -u ssh --since today --no-pager 2>/dev/null | grep -c 'Accepted [a-z-]* for mother '); echo "${c:-0}"; }
mref() { c=$(journalctl -u ssh --since today --no-pager 2>/dev/null | grep -cE 'mother.*(not allowed|expired|Failed password)|(not allowed|expired|Failed password).*mother'); echo "${c:-0}"; }
sshd_desc() {
    f=/etc/ssh/sshd_config
    [ -e "$f" ] || { echo "missing"; return; }
    if [ -f "$DEF" ] && cmp -s "$f" "$DEF"; then echo "$(stat -c %s "$f") bytes, same as the Debian default"
    else echo "$(stat -c %s "$f") bytes of $(stat -c %y "$f" | cut -d. -f1), NOT the default"; fi
}
ssh_off() { ! sshd -T >/dev/null 2>&1 && ! ss -Htln 2>/dev/null | awk '{print $4}' | grep -qE '[:.]22$'; }
prl() {
    x=$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin" {print $2}')
    [ -z "$x" ] && ssh_off && x="no (SSH off)"
    echo "${x:-?}"
}
unknown_programs() {
    find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -type f -newermt 2026-10-23 -print0 2>/dev/null \
        | xargs -0 -r dpkg -S 2>&1 >/dev/null | sed -n 's/.*matching pattern //p' | sort -u \
        | grep -vxF "$(printf '%s\n' $KF)"
}
# Wazuh agent (welcome, ns1): official package of the version of the SIEM; its sha256 is the one of the signed index of Wazuh
SIEM=10.4.1.5; WZV=4.14.11-1; WZH=af1dd6e83350ecdb3e9c26a6467e3cc701766bf5519f63b3f213148dd5e8e89d
WZURL=https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${WZV}_amd64.deb
OC=/var/ossec/etc/ossec.conf; EVE=/var/log/suricata/eve.json
wz_ver() { dpkg-query -W -f='${Status}|${Version}\n' wazuh-agent 2>/dev/null | awk -F'|' '$1 ~ / installed$/ {print $2}'; }
wz_pkg() { dpkg-query -W -f='${Status}\n' wazuh-agent wazuh-manager 2>/dev/null | grep -q ' installed$'; }
wz_st() { sed -n "s/^status='\([a-z]*\)'.*/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null | head -n 1; }
wz_eve() { grep -qF "<location>$EVE</location>" "$OC" 2>/dev/null; }
wz_reach() { timeout 5 bash -c "exec 3<>/dev/tcp/$SIEM/$1" 2>/dev/null; }
eve_alerts() { c=$(grep -c '"event_type":"alert"' "$EVE" 2>/dev/null); echo "${c:-0}"; }

# key indicators, one per line "name=value": the same function before and after gives the comparison table
counters() {
    echo "mother=$(acc mother)"
    echo "aptusr=$(acc aptusr)"
    echo "crontab: lines of ice=$(cnt -E '/usr/local/bin/ice|/tmp/(ice|next)' /etc/crontab)"
    echo "crontab: renicer, resizer, regreat=$(cnt /usr/bin/renicer /etc/crontab), $(cnt /usr/bin/resizer /etc/crontab), $(cnt /usr/bin/regreat /etc/crontab)"
    echo "crontab: other unknown lines=$(other_cron | grep -c .)"
    echo "personal crontabs: lines of the attack=$(ucron_hits)"
    echo "cron files with the attack=$(cronfiles_hits | grep -c .)"
    echo "files of the attack in place=$(files_present)"
    echo "programs running=$(procs | grep -c .)"
    echo "keys walid@group9.umons=$(walid_hits)"
    echo "keys of root (all)=$(root_keys)"
    echo "sshd_config=$(sshd_desc)"
    echo "SSH: root may log in=$(prl)"
    echo "mother: SSH logins accepted today=$(mlog)"
    echo "mother: SSH logins refused today=$(mref)"
}

state_full() {
    echo "-- identity"
    p "machine" "$(hostname), $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-?}"), up since $(uptime -s)"
    p "addresses" "$(ip -4 -br addr 2>/dev/null | awk '$1!="lo" {print $1" "$3}' | tr '\n' ' ')"
    p "MAC" "$(ip -br link 2>/dev/null | awk '$1!="lo" {print $1" "$3}' | tr '\n' ' ')"
    echo "-- accounts"
    p "mother" "$(acc mother)"
    p "aptusr" "$(acc aptusr)"
    p "members of the group sudo" "$(getent group sudo | cut -d: -f4)"
    x=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' '); p "other accounts with uid 0" "${x:-none}"
    p "accounts created since 11-01" "$(for u in $NEWUSERS; do getent passwd "$u" >/dev/null && printf '%s ' "$u" || printf '%s(removed) ' "$u"; done)"
    x=$(grep -rlE 'mother|aptusr' /etc/sudoers /etc/sudoers.d 2>/dev/null | tr '\n' ' '); p "sudo rules naming mother/aptusr" "${x:-none}"
    echo "-- persistence"
    p "/etc/crontab: lines of ice" "$(cnt -E '/usr/local/bin/ice|/tmp/(ice|next)' /etc/crontab)"
    p "/etc/crontab: renicer, resizer, regreat" "$(cnt /usr/bin/renicer /etc/crontab), $(cnt /usr/bin/resizer /etc/crontab), $(cnt /usr/bin/regreat /etc/crontab)"
    other_cron | sed 's/^/     other line /'
    p "personal crontabs" "$(ls /var/spool/cron/crontabs 2>/dev/null | tr '\n' ' ')(lines of the attack: $(ucron_hits))"
    x=$(cronfiles_hits | tr '\n' ' '); p "cron files with the attack" "${x:-none}"
    x=$(find /etc/systemd/system -type f -newermt 2026-11-01 2>/dev/null | tr '\n' ' '); p "systemd units added since 11-01" "${x:-none}"
    [ -s /etc/ld.so.preload ] && p "/etc/ld.so.preload (rootkit?)" "PRESENT: $(tr '\n' ' ' < /etc/ld.so.preload)"
    command -v atq >/dev/null 2>&1 && p "at jobs" "$(atq 2>/dev/null | wc -l)"
    echo "-- files of the attack"
    for f in $KF $LOCKS; do [ -e "$f" ] && p "$f" "$(finfo "$f")"; done
    p "files of the attack in place" "$(files_present) (locks of ice: $(ls -d $LOCKS 2>/dev/null | tr '\n' ' '))"
    for f in $UNKNOWN; do [ -e "$f" ] && p "not from a package: $f" "$(finfo "$f")"; done
    [ -z "$UNKNOWN" ] && p "other programs not from a package" "none"
    echo "-- running"
    procs | cut -c1-150 | sed 's/^/     /'
    p "programs of the attack running" "$(procs | grep -c .) (zombies of finished attempts: $(zombies))"
    echo "-- SSH"
    p "/etc/ssh/sshd_config" "$(sshd_desc)"
    for f in /etc/ssh/sshd_config.d/*; do [ -f "$f" ] && p "  drop-in $f" "$(stat -c %s "$f") bytes, $(dpkg -S "$f" >/dev/null 2>&1 && echo 'from a package' || echo 'not from a package')"; done
    p "effective settings" "$(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|usepam|authorizedkeysfile) ' | tr '\n' ' ')"
    p "keys of root" "$(root_keys) (walid@group9.umons: $(walid_hits) in all the authorized_keys)"
    x=$(keyfiles | tr '\n' ' '); p "authorized_keys files" "${x:-none}"
    echo "-- network and logins"
    p "connections to the server of ice" "$(ss -Htn 2>/dev/null | grep -c '10\.222\.0\.86')"
    x=$(grep -n 'safeupdate' /etc/hosts 2>/dev/null | tr '\n' ' '); p "/etc/hosts lines for safeupdate" "${x:-none}"
    p "host firewall rules (renicer flushes them)" "iptables $(iptables -S 2>/dev/null | grep -c '^-A'), nft $(nft list ruleset 2>/dev/null | grep -cE '^[[:space:]]+(ip|tcp|udp|ct|iif|oif|meta|counter|accept|drop)')"
    p "outgoing SSH connections" "$(ss -Htn state established '( dport = :22 )' 2>/dev/null | grep -c .)"
    p "mother: SSH logins today" "$(mlog) accepted, $(mref) refused"
    p "logins as aptusr or root (whole journal)" "$(journalctl -u ssh --no-pager 2>/dev/null | grep -cE 'Accepted [a-z-]+ for (aptusr|root) ')"
}

# ---------- complete check of the machine (read-only, also on a clean machine)
ck() { printf '   %-4s %-38s %s\n' "$1" "$2" "$3"; }
svc() {
    for s in "$@"; do
        if systemctl cat "$s.service" >/dev/null 2>&1; then
            st=$(systemctl is-active "$s" 2>/dev/null); en=$(systemctl is-enabled "$s" 2>/dev/null)
            if [ "$st" = active ]; then ck OK "service $s" "active, at boot: $en"; else ck FAIL "service $s" "$st, at boot: $en"; fi
        else
            ck INFO "service $s" "not installed"
        fi
    done
}
port_on() { ss -Htln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"; }
port_net() { ss -Htln 2>/dev/null | awk '{print $4}' | grep -E "[:.]$1\$" | grep -qvE '^(127\.|\[::1\])'; }
ports_expect() { for x in "$@"; do if port_on "$x"; then ck OK "port $x" "listening"; else ck FAIL "port $x" "not listening"; fi; done; }
ports_closed() { for x in "$@"; do if port_net "$x"; then ck WARN "port $x" "open on the network (should be closed)"; else ck OK "port $x" "closed to the network"; fi; done; }
mask() {
    sed -E -e 's/( -p|--password[= ]|[Pp]assword[=: ]+|IDENTIFIED BY +|passwd -[0-9a-z]+ +)[^ ;|]+/\1*****/g' \
           -e 's/(echo +)[^|]*(\| *(chpasswd|sudo -S|passwd))/\1*****\2/g'
}
# moments of the attack (local time): S = known action of the attacker, W = only an hourly run of ice
win() {
    d=${1% *}; t=${1#* }; h=${t%:*}; m=${t#*:}
    case "$d $h" in
        "2026-11-19 13") echo "S:order 1 of ice (11-19 13:26-13:40)"; return ;;
        "2026-11-22 11"|"2026-11-22 12") echo "S:order 2 of ice (11-22 11:15-12:03)"; return ;;
        "2026-12-02 10") echo "S:order 3 of ice (12-02 10:28)"; return ;;
    esac
    case "$d" in 2026-11-1[0-8]|2026-11-0*|2026-10-*) ;; *)
        case "$h" in
            01) [ "$m" -ge 15 ] && { echo "S:night run of the backdoors (01:15-02:05)"; return; } ;;
            02) [ "$m" -le 5 ] && { echo "S:night run of the backdoors (01:15-02:05)"; return; } ;;
        esac ;;
    esac
    case "$m" in 30|31|32|33|34|35) echo "W:same minutes as the hourly run of ice (:30), maybe a coincidence" ;; esac
}
wlabel() { w=$(win "$1"); [ -n "$w" ] && echo " (${w#?:})"; }
wz_line() {
    wzv=$(wz_ver); wzs=$(wz_st)
    if [ -z "$wzv" ]; then ck WARN "Wazuh agent (to the SIEM $SIEM)" "not installed: the SIEM receives nothing from this machine"
    elif [ "$wzs" = connected ]; then ck OK "Wazuh agent (to the SIEM $SIEM)" "version $wzv, connected"
    else ck WARN "Wazuh agent (to the SIEM $SIEM)" "version $wzv, state: ${wzs:-unknown}"; fi
    if [ "$PROFILE" = welcome ]; then
        if wz_eve; then ck OK "Suricata alerts to the SIEM" "$EVE read by the agent"
        else ck WARN "Suricata alerts to the SIEM" "$EVE not read by any agent"; fi
    fi
}

cust_data() {
    V=/var/vmail/group4.umons
    SP='vmail|Maildir|mysql|mariadb|group4-mail|\.pw|virtual_users|virtual_aliases|/var/lib/mysql|dump|tar |zip|scp |rsync|base64|ncat|nc |curl .*(-T|--upload|-F |--data|-d )'
    L=$(journalctl _COMM=sudo --since 2026-11-01 -o short-iso --no-pager 2>/dev/null | grep 'COMMAND=' | grep -E "COMMAND=.*($SP)")
    S=$(echo "$L" | grep -E ' (mother|aptusr|root) : ' | grep .)
    if [ -z "$S" ]; then
        ck OK "sudo commands on customer data" "none by mother, aptusr or root since 11-01 (team: $(echo "$L" | grep -c ' user : '))"
    else
        ck WARN "sudo commands on customer data" "$(echo "$S" | grep -c .) by mother, aptusr or root since 11-01 (team: $(echo "$L" | grep -c ' user : ')):"
        echo "$S" | mask | sed -E 's/^([0-9T:-]{16})[^ ]* [^ ]+ sudo\[[0-9]+\]: +/\1 /' | cut -c1-170 | head -15 | sed 's/^/          /'
    fi
    for h in /root/.bash_history /root/.mysql_history /root/.mariadb_history /home/*/.bash_history /home/*/.mysql_history /home/*/.mariadb_history; do
        [ -f "$h" ] || continue
        n=$(grep -cE "$SP" "$h" 2>/dev/null)
        case "$h" in
            */mother/*|*/aptusr/*) [ "$n" -gt 0 ] && ck WARN "history $h" "$n commands on customer data" ;;
            *) [ "$n" -gt 0 ] && ck INFO "history $h" "$n commands on customer data (last read $(stat -c %x "$h" | cut -c1-16))" ;;
        esac
    done
    if [ -d "$V" ]; then
        if findmnt -no OPTIONS -T "$V" 2>/dev/null | grep -q noatime; then
            ck WARN "mailbox reads" "file system mounted noatime: reads leave no trace"
        else
            LG=$W/imap-logins
            journalctl -u dovecot --since 2026-11-01 -o short-unix --no-pager 2>/dev/null \
                | sed -nE -e 's/^([0-9]+)[.0-9]* .*imap-login: Login: user=<([^>]+)>.*/\2 \1/p' -e 's/^([0-9]+)[.0-9]* .*imap\(([^)]+)\).*/\2 \1/p' > "$LG"
            [ -s "$LG" ] || ck WARN "IMAP sessions in the journal" "none found since 11-01: reads cannot be matched to logins (check the Dovecot log)"
            for d in "$V"/*/; do
                [ -d "$d" ] || continue
                u=$(basename "$d"); a=$u@group4.umons
                n=$(find "$d" -type f \( -path '*/cur/*' -o -path '*/new/*' \) 2>/dev/null | wc -l)
                R=$(find "$d" -type f \( -path '*/cur/*' -o -path '*/new/*' \) -printf '%A@ %T@\n' 2>/dev/null \
                    | awk '$1-$2>60 {print int($1/60)*60}' | sort | uniq -c | awk '$1>=5 {print $2":"$1}')
                sus=; okb=0
                for b in $R; do
                    t=${b%:*}; c=${b#*:}
                    if awk -v u="$a" -v t="$t" '$1==u && $2>=t-900 && $2<=t+120 {f=1} END {exit !f}' "$LG"; then
                        okb=$((okb + 1))
                    else
                        tm=$(date -d @"$t" '+%F %H:%M'); w=$(win "$tm"); sus="$sus $tm, $c messages${w:+, ${w#?:}};"
                    fi
                done
                last=$(awk -v u="$a" '$1==u {l=$2} END {print l}' "$LG"); [ -n "$last" ] && last=$(date -d @"$last" '+%F %H:%M') || last=never
                if [ -n "$sus" ] && [ -s "$LG" ]; then ck WARN "mailbox $u" "$n messages; read WITHOUT an IMAP session of $u:$sus last login $last"
                elif [ -n "$sus" ]; then ck INFO "mailbox $u" "$n messages; group reads:$sus (no IMAP log to compare)"
                else ck OK "mailbox $u" "$n messages; $okb group reads, all during an IMAP session of $u; last login $last"; fi
            done
            ck INFO "IMAP logins since 11-01 (user from)" "$(journalctl -u dovecot --since 2026-11-01 --no-pager 2>/dev/null | grep -oE 'Login: user=<[^>]+>.*rip=[0-9a-f.:]+' | sed -E 's/Login: user=<([^>]+)>.*rip=([0-9a-f.:]+)/\1 \2/' | sort | uniq -c | awk '{print $2" from "$3" ("$1")"}' | tr '\n' ';')"
        fi
    else
        ck INFO "mailboxes" "$V not found"
    fi
    for f in /etc/group4-mail/*.pw /usr/bin/mariadb-dump /usr/bin/mysqldump /etc/postfix/mysql-*.cf /etc/dovecot/conf.d/99-group4-virtual.conf; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        at=$(date -d @"$(stat -c %X "$f")" '+%F %H:%M'); w=$(win "$at")
        case "$f:$w" in
            /etc/postfix/*|/etc/dovecot/*) ck INFO "last read of $f" "$at (read by the service itself)" ;;
            *:S:*) ck WARN "last read of $f" "$at (${w#S:})" ;;
            *) ck INFO "last read of $f" "$at$(wlabel "$at")" ;;
        esac
    done
    MU=$(id -u mother 2>/dev/null); AU=999
    x=$(journalctl -t postfix/pickup --since 2026-11-01 --no-pager 2>/dev/null | grep -oE 'uid=[0-9]+ from=<[^>]*>' | sort | uniq -c | awk '{print $2" "$3" ("$1")"}' | tr '\n' ';')
    if echo "$x" | grep -qE "uid=(${MU:-x}|$AU) "; then ck WARN "mail sent by local programs" "$x"; else ck INFO "mail sent by local programs" "${x:-none}"; fi
    x=$(find /var/www -type f -name '*.php' -newermt 2026-11-04 2>/dev/null | tr '\n' ' '); ck INFO "PHP files changed since 11-04" "${x:-none}"
    x=$(zcat -f /var/log/nginx/access.log* 2>/dev/null | grep -cE '\.pw|/etc/passwd|\.git/|phpmyadmin|\.env|\.sql|dump'); ck INFO "web requests for sensitive paths" "${x:-0}"
    if command -v mariadb >/dev/null 2>&1; then
        x=$(mariadb -N -B -e "SELECT COUNT(*), SUM(active=1), SUM(active=0) FROM mailserver.virtual_users" 2>/dev/null | tr '\t' ' ')
        ck INFO "database accounts (all active waiting)" "${x:-not readable}"
        x=$(journalctl -u mariadb --since 2026-11-01 --no-pager 2>/dev/null | grep -c 'Access denied')
        if [ "${x:-0}" -gt 0 ]; then ck WARN "database: refused logins since 11-01" "$x"; else ck OK "database: refused logins since 11-01" "0"; fi
    fi
}

full_check() {
    echo "-- system"
    x=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')
    if [ -z "$x" ]; then ck OK "failed services" "none"; else ck FAIL "failed services" "$x"; fi
    x=$(df -P / | awk 'NR==2 {sub("%","",$5); print $5}')
    if [ "$x" -ge 95 ]; then ck FAIL "disk /" "$x% used"; elif [ "$x" -ge 85 ]; then ck WARN "disk /" "$x% used"; else ck OK "disk /" "$x% used"; fi
    ck INFO "memory" "$(free -m | awk '/^Mem/ {print $7" MB available of "$2" MB"}')"
    x=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
    if [ "$x" = yes ]; then ck OK "clock synchronised (NTP)" "yes"; else ck WARN "clock synchronised (NTP)" "${x:-unknown}: log times may be wrong"; fi
    x=$(apt list --upgradable 2>/dev/null | grep -c upgradable); y=$(apt list --upgradable 2>/dev/null | grep -c -- '-security')
    if [ "$y" -gt 0 ]; then ck WARN "security updates waiting" "$y (of $x updates)"; else ck OK "security updates waiting" "0 ($x other updates)"; fi
    echo "-- accounts and access"
    x=$(getent group sudo | cut -d: -f4)
    case ",$x," in *,mother,*|*,aptusr,*) ck FAIL "members of sudo" "$x" ;; *) ck OK "members of sudo" "$x" ;; esac
    x=$(awk -F: '$3==0 || ($3>=1000 && $3<60000) {print $1":"$7}' /etc/passwd | while IFS=: read -r u s; do
            case "$s" in */nologin|*/false|'') continue ;; esac
            [ "$(passwd -S "$u" 2>/dev/null | awk '{print $2}')" = P ] && printf '%s ' "$u"
        done)
    ck INFO "accounts that can log in" "${x:-none}"
    if ssh_off; then
        ck OK "SSH: root login" "refused: SSH is off (nothing listening on 22)"
        ck OK "SSH: PAM" "not used: SSH is off"
        ck INFO "SSH: password logins" "none: SSH is off"
    else
        x=$(prl); if [ "$x" = no ]; then ck OK "SSH: root login" "refused"; else ck WARN "SSH: root login" "$x"; fi
        x=$(sshd -T 2>/dev/null | awk '$1=="usepam" {print $2}'); if [ "$x" = yes ]; then ck OK "SSH: PAM" "yes"; else ck WARN "SSH: PAM" "${x:-?}"; fi
        ck INFO "SSH: password logins" "$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication" {print $2}')"
    fi
    x=$(journalctl -u ssh --since -7d --no-pager 2>/dev/null | grep -oE 'Accepted [a-z-]+ for [^ ]+ from [0-9a-f.:]+' | awk '{print $4"@"$6}' | sort | uniq -c | awk '{print $2" ("$1")"}' | tr '\n' ' ')
    ck INFO "SSH logins, 7 days (user@source)" "${x:-none}"
    ck INFO "SSH refused or failed, 7 days" "$(journalctl -u ssh --since -7d --no-pager 2>/dev/null | grep -cE 'Failed password|Invalid user|not allowed|expired')"
    echo "-- integrity"
    PK=$(dpkg-query -W -f='${Package}\n' openssh-server openssh-client sudo passwd login util-linux procps coreutils findutils cron bash dash libpam-modules libpam-runtime iproute2 systemd 2>/dev/null | tr '\n' ' ')
    x=$(dpkg --verify $PK 2>/dev/null | awk '$2 != "c" && $NF ~ /^\/(usr\/)?(s?bin|lib|lib64|libexec)\//' | head -10 | tr '\n' ';')
    if [ -z "$x" ]; then ck OK "system programs unchanged" "dpkg --verify of $(echo $PK | wc -w) packages (ssh, sudo, login, cron, shells, ps, ss...)"
    else ck FAIL "system programs changed" "$x"; fi
    x=$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -4000 -newermt 2026-11-04 2>/dev/null | while read -r f; do dpkg -S "$f" >/dev/null 2>&1 || printf '%s ' "$f"; done)
    if [ -z "$x" ]; then ck OK "new setuid programs" "none"; else ck FAIL "new setuid programs" "$x"; fi
    if [ -s /etc/ld.so.preload ]; then ck FAIL "/etc/ld.so.preload" "present"; else ck OK "/etc/ld.so.preload" "absent"; fi
    x=$(find /etc/systemd/system -maxdepth 1 -type f -newermt 2026-11-04 2>/dev/null | tr '\n' ' '); ck INFO "systemd units added since 11-04" "${x:-none}"
    for f in /home/*/.thunderbird/*/logins.json /root/.thunderbird/*/logins.json; do
        [ -f "$f" ] || continue
        at=$(date -d @"$(stat -c %X "$f")" '+%F %H:%M'); ck INFO "saved mail passwords $f" "last read $at$(wlabel "$at")"
    done
    case "$PROFILE" in
    welcome)
        echo "-- services of welcome"
        svc nginx postfix dovecot mariadb suricata
        x=$(systemctl list-units --type=service --all --no-legend --plain 'php*-fpm.service' 2>/dev/null | awk '{print $1}' | head -1); [ -n "$x" ] && svc "${x%.service}"
        ports_expect 25 80 443 587 993
        ports_closed 143 110 995 3306
        if ! command -v nginx >/dev/null 2>&1; then ck INFO "nginx configuration" "nginx not installed"
        elif nginx -t >/dev/null 2>&1; then ck OK "nginx configuration" "valid (nginx -t)"; else ck FAIL "nginx configuration" "$(nginx -t 2>&1 | tail -1)"; fi
        if command -v postfix >/dev/null 2>&1; then
            x=$(postfix check 2>&1 | head -2 | tr '\n' ' '); if [ -z "$x" ]; then ck OK "postfix configuration" "valid (postfix check)"; else ck WARN "postfix check" "$x"; fi
            x=$(postconf -h mynetworks 2>/dev/null); case "$x" in '') ck INFO "postfix mynetworks" "not readable" ;; *10.*|*0.0.0.0*|*192.168.*|*172.*) ck FAIL "postfix mynetworks" "$x (open relay risk)" ;; *) ck OK "postfix mynetworks" "$x" ;; esac
        else
            ck INFO "postfix configuration" "postfix not installed"
        fi
        for pt in 25 587; do
            x=$(echo QUIT | timeout 8 openssl s_client -starttls smtp -connect 127.0.0.1:$pt -brief 2>&1 | grep -E 'Protocol version|Peer certificate' | tr '\n' ' ')
            if [ -n "$x" ]; then ck OK "TLS on $pt (STARTTLS)" "$x"; else ck FAIL "TLS on $pt (STARTTLS)" "no TLS handshake"; fi
        done
        x=$(echo | timeout 8 openssl s_client -connect 127.0.0.1:993 -brief 2>&1 | grep -E 'Protocol version|Peer certificate' | tr '\n' ' ')
        if [ -n "$x" ]; then ck OK "TLS on 993 (IMAPS)" "$x"; else ck FAIL "TLS on 993 (IMAPS)" "no TLS handshake"; fi
        for f in /etc/ssl/group4/group4.crt /etc/ssl/group4/group4-fullchain.pem; do
            [ -f "$f" ] || continue
            end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2); dl=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
            if [ "$dl" -gt 30 ]; then ck OK "certificate" "$(openssl x509 -in "$f" -noout -subject 2>/dev/null | sed 's/^subject= *//'), until $end ($dl days)"
            else ck WARN "certificate" "expires in $dl days ($end)"; fi
            break
        done
        x=$(curl -s -o /dev/null -m 8 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null)
        if [ "$x" = 200 ]; then ck OK "web page over HTTP (local)" "200"; else ck FAIL "web page over HTTP (local)" "${x:-no answer}"; fi
        x=$(curl -sk -o /dev/null -m 8 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/ 2>/dev/null)
        if [ "$x" = 200 ]; then ck OK "web page over HTTPS (local)" "200"; else ck FAIL "web page over HTTPS (local)" "${x:-no answer}"; fi
        x=$(postqueue -p 2>/dev/null | tail -1)
        case "$x" in *empty*) ck OK "mail queue" "empty" ;; '') ck INFO "mail queue" "not readable" ;;
            *) n=$(echo "$x" | grep -oE '[0-9]+ Request' | grep -oE '[0-9]+'); if [ "${n:-0}" -gt 20 ]; then ck WARN "mail queue" "$x"; else ck INFO "mail queue" "$x"; fi ;; esac
        ck INFO "mail in the last 7 days" "delivered here $(journalctl -t postfix/virtual -t postfix/lmtp --since -7d --no-pager 2>/dev/null | grep -c 'status=sent'), sent out $(journalctl -t postfix/smtp --since -7d --no-pager 2>/dev/null | grep -c 'status=sent'), refused $(journalctl -t postfix/smtpd --since -7d --no-pager 2>/dev/null | grep -c 'NOQUEUE: reject')"
        if [ -f /var/log/suricata/fast.log ]; then
            A=$(zcat -f /var/log/suricata/fast.log* 2>/dev/null | awk '{d=substr($1,7,4) substr($1,1,2) substr($1,4,2); if (d>="20261125") print}')
            ck INFO "Suricata alerts since 11-25" "$(echo "$A" | grep -c .); most frequent signatures and sources:"
            echo "$A" | sed -nE 's/.*\[\*\*\] \[[0-9:]+\] (.*) \[\*\*\].*/\1/p' | sort | uniq -c | sort -rn | head -5 | sed 's/^/          /'
            echo "$A" | grep -oE '\{[A-Z]+\} [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -5 | sed 's/^/          source /'
        fi
        wz_line
        echo "-- customer data: was it read by the attacker? (mailboxes, database, passwords of the database)"
        cust_data > "$W/cust"; cat "$W/cust"
        if grep -q '^   WARN' "$W/cust"; then
            echo "   => customer data: SIGNS TO CHECK (lines WARN above)."
        else
            echo "   => customer data: no sign that mailboxes or database were read by the attacker. Limits: ice ran as root, and root"
            echo "      reads without sudo leave no log line; the access time of a file changes at most once a day (relatime)."
        fi
        ;;
    ns1)
        echo "-- services of ns1"
        svc named
        ports_expect 53
        if named-checkconf -z >/dev/null 2>&1; then ck OK "BIND configuration and zones" "valid (named-checkconf -z)"
        else ck FAIL "BIND configuration" "$(named-checkconf -z 2>&1 | grep -v 'loaded serial' | head -2 | tr '\n' ' ')"; fi
        x=$(dig +short @127.0.0.1 welcome.group4.umons 2>/dev/null | tr '\n' ' '); if [ -n "$x" ]; then ck OK "our name welcome.group4.umons" "$x"; else ck FAIL "our name welcome.group4.umons" "no answer"; fi
        ck INFO "MX of group4.umons" "$(dig +short @127.0.0.1 group4.umons MX 2>/dev/null | tr '\n' ' ')"
        x=$(dig +short @127.0.0.1 welcome.group7.umons 2>/dev/null | tr '\n' ' '); if [ -n "$x" ]; then ck OK "names of the other groups" "welcome.group7.umons -> $x"; else ck WARN "names of the other groups" "welcome.group7.umons not resolved"; fi
        x=$(grep -n 'validate-except' /etc/bind/named.conf.options 2>/dev/null | tr '\n' ' '); ck INFO "DNSSEC exception validate-except" "${x:-not in named.conf.options}"
        x=$(rndc nta -dump 2>/dev/null | grep . | tr '\n' ' '); ck INFO "temporary DNSSEC exceptions (rndc nta)" "${x:-none}"
        wz_line
        ;;
    siem)
        echo "-- services of the SIEM"
        svc wazuh-indexer wazuh-manager wazuh-dashboard filebeat
        ports_expect 1514 1515 443 9200 55000
        x=$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -E '^ +ID:' | sed 's/^ *//' | tr '\n' ';'); ck INFO "Wazuh agents" "${x:-none yet}"
        x=$(/var/ossec/bin/agent_control -l 2>/dev/null | awk -F', ' '/Name: welcome,/ {print $NF}' | head -n 1)
        if [ "$x" = Active ]; then ck OK "agent of welcome (with Suricata)" "Active"
        else ck WARN "agent of welcome (with Suricata)" "${x:-not registered}: pfSense rule DMZ -> SIEM 1514-1515, then state_welcome.sh on welcome"; fi
        AJ=/var/ossec/logs/alerts/alerts.json
        x=$(grep -h 'Suricata: Alert' "$AJ" 2>/dev/null | grep -oE '"agent":\{"id":"[0-9]+","name":"[^"]+"' | sed -E 's/.*"name":"//; s/"$//' | sort | uniq -c | awk '{printf "%s %s; ", $2, $1}')
        ck INFO "Suricata alerts received today (agent count)" "${x:-none yet}"
        x=$(grep -h 'Suricata: Alert' "$AJ" 2>/dev/null | tail -n 1 | sed -nE 's/^\{"timestamp":"([^"]{19})[^"]*".*"description":"Suricata: Alert - ([^"]*)".*/\1 \2/p' | cut -c1-110)
        [ -n "$x" ] && ck INFO "last Suricata alert (time of the SIEM)" "$x"
        ;;
    esac
}
totals() { echo "$(grep -c '^   OK ' "$1") OK, $(grep -c '^   WARN' "$1") WARN, $(grep -c '^   FAIL' "$1") FAIL, $(grep -c '^   INFO' "$1") INFO"; }
compare_checks() {
    awk 'NR==FNR { if ($0 ~ /^   (OK  |WARN|FAIL|INFO) /) b[substr($0,9,38)] = substr($0,4,4); next }
         $0 ~ /^   (OK  |WARN|FAIL|INFO) / { k = substr($0,9,38); a = substr($0,4,4)
             if ((k in b) && b[k] != a && a != "INFO") { printf "   %-38s %s -> %s\n", k, b[k], a; n++ } }
         END { if (!n) print "   no change" }' "$1" "$2"
}

# ---------- 0. which machine, who is running it, snapshot
H=$(hostname)
MACS=$(ip -br link 2>/dev/null | awk '$1!="lo" {print tolower($3)}')
IPS=$(ip -4 -o addr show 2>/dev/null | awk '$2!="lo" {split($4,a,"/"); print a[1]}')
echo "== DISINFECTION of $PROFILE - $(date '+%F %T')"
echo "   This machine: $H, addresses $(echo $IPS), MAC $(echo $MACS)"
echo "   Seen on 2026-12-02: $P_SEEN"
OK=no
[ -n "$P_MAC" ] && echo "$MACS" | grep -qx "$P_MAC" && OK=yes
[ -n "$P_HOST" ] && [ "$H" = "$P_HOST" ] && echo "$IPS" | grep -qx "$P_IP" && OK=yes
if [ "$OK" = no ]; then
    echo "   WARNING: this does not look like $PROFILE (expected ${P_HOST:+host $P_HOST, }address $P_IP${P_MAC:+, MAC $P_MAC})."
    ask "Are you sure this is $PROFILE?" || { echo "   Stopped: nothing changed. Use the script of this machine."; exit 1; }
fi
OP=${SUDO_USER:-root}
case "$OP" in
    mother|aptusr) echo "   STOP: you are logged in as $OP, the account this script locks. Log in as your own account (user)."; exit 1 ;;
esac
ADMINS=$(getent group sudo | cut -d: -f4 | tr ',' '\n' | grep -vxE 'mother|aptusr' | grep . | tr '\n' ' ')
if [ -z "$ADMINS" ]; then
    echo "   STOP: the group sudo has no member besides mother and aptusr: after the lock nobody could use sudo."
    echo "   First give sudo to your account: usermod -aG sudo <your account>, log in again, then run this again."
    exit 1
fi
echo "   You: $OP. Administrators that stay: $ADMINS"
ask "Did you take the PVE snapshot of this VM (pre-disinfection, with RAM)?" || { echo "   Take it first: PVE > VM > Snapshots > Take Snapshot. Nothing changed."; exit 1; }

Q=/root/quarantine-$DATE-$PROFILE
B=/root/fixes-backup-$DATE-disinfection
W=$(mktemp -d /root/.disinfect.XXXXXX) || exit 1
mkdir -p "$Q" "$B" && chmod 700 "$Q" "$B" || exit 1
: > "$W/results"
U=${SUDO_USER:-}
{ [ -z "$U" ] || [ "$U" = root ]; } && U=$(getent passwd 1000 | cut -d: -f1)
UH=; [ -n "$U" ] && UH=$(getent passwd "$U" | cut -d: -f6)
DESK=; [ -n "$U" ] && DESK=$(sudo -u "$U" xdg-user-dir DESKTOP 2>/dev/null)
[ -n "$DESK" ] && [ -d "$DESK" ] || DESK=$UH/Desktop
[ -n "$UH" ] && [ -d "$DESK" ] || DESK=$UH
[ -n "$DESK" ] && [ -d "$DESK" ] || DESK=/root
SUMF=$DESK/disinfection-$DATE-$PROFILE.txt
echo "   Quarantine: $Q   Backups: $B"
echo "   Summary for you: $SUMF"

# ---------- urgent: regreat powers the machine off at :42
if grep -q '/usr/bin/regreat' /etc/crontab 2>/dev/null; then
    step "first regreat: it powers this machine off every hour at :42 (now it is $(date +%H:%M))"
    grep -n '/usr/bin/regreat' /etc/crontab | sed 's/^/     /'
    why "order of 2026-12-02 10:28 from the server of ice: /usr/bin/regreat runs 'poweroff -f' and /etc/crontab starts it every hour at :42 (MITRE T1529). If the machine goes off during the next steps, they stop half way."
    echo "   Commands: cp -a /etc/crontab $B/crontab.before-regreat; sed -i '\\#/usr/bin/regreat#d' /etc/crontab"
    if ask "Remove the regreat lines now?"; then
        noimm /etc/crontab
        run "cp -a /etc/crontab $B/crontab.before-regreat" && run "sed -i '\\#/usr/bin/regreat#d' /etc/crontab"
        if grep -q '/usr/bin/regreat' /etc/crontab; then res "regreat lines (urgent)" "FAILED: still there"
        else res "regreat lines (urgent)" "done, lines removed ($(cnt /usr/bin/regreat $B/crontab.before-regreat))"; fi
    else
        res "regreat lines (urgent)" "skipped (N): the machine goes off at :42"
    fi
fi

# ---------- 1. state before (read-only)
step "state before (read-only, about 30 seconds)"
NEWUSERS=$(journalctl --since 2026-11-01 --no-pager 2>/dev/null | grep -oE 'new user: name=[^,]+' | cut -d= -f2 | sort -u | tr '\n' ' ')
UNKNOWN=$(unknown_programs | tr '\n' ' ')
CRONPROGS=$(grep -hE "$KP" /etc/crontab /var/spool/cron/crontabs/* 2>/dev/null | grep -oE '/[^ ]+' | grep -E "$KP" | sort -u | tr '\n' ' ')
state_full
counters > "$W/before"
res "state before" "saved (table at the end)"
step "complete check of $PROFILE BEFORE the cleaning (read-only, about a minute)"
full_check | tee "$W/check_before"
echo "   Totals before: $(totals "$W/check_before")"
res "complete check before" "$(totals "$W/check_before")"

# ---------- reinfection since the first cleaning, and things that are not ours (read-only)
step "reinfection since the first cleaning, and things that are not ours (read-only)"
: > "$W/problems"; : > "$W/notes"
prob() { echo "$1" >> "$W/problems"; echo "   PROBLEM: $1"; }
note() { echo "$1" >> "$W/notes"; echo "   note:    $1"; }
FIRSTLOG=$(ls -1tr /root/disinfection-*-"$PROFILE".log 2>/dev/null | grep -vxF "$LOG" | head -n 1)
PREVLOG=$(ls -1t /root/disinfection-*-"$PROFILE".log 2>/dev/null | grep -vxF "$LOG" | head -n 1)
REFT=
if [ -n "$PREVLOG" ]; then
    REFT=$(date -d @"$(stat -c %Y "$PREVLOG")" '+%F %T')
    echo "   First cleaning of this machine: $(date -d @"$(stat -c %Y "$FIRSTLOG")" '+%F %T'). Last run before this one ended at $REFT:"
    echo "   the traces of the attack are checked now, the logins, accounts, sudo and new files since $REFT."
    n=$(files_present); [ "$n" -gt 0 ] && prob "reinfection: $n files of the attack are back ($(for f in $KF; do [ -e "$f" ] && printf '%s ' "$f"; done))"
    n=$(( $(cnt -E "$KP" /etc/crontab) + $(ucron_hits) + $(cronfiles_hits | grep -c .) )); [ "$n" -gt 0 ] && prob "reinfection: $n cron lines of the attack are back"
    getent passwd aptusr >/dev/null && prob "reinfection: the account aptusr is back ($(acc aptusr))"
    getent passwd mother >/dev/null && ! locked mother && prob "reinfection: mother can be used again ($(acc mother))"
    n=$(walid_hits); [ "$n" -gt 0 ] && prob "reinfection: the attacker key walid@group9.umons is back ($n)"
    n=$(procs | grep -c .); [ "$n" -gt 0 ] && prob "reinfection: $n programs of the attack are running"
    case "$PROFILE" in
        welcome|ns1|test|test2) [ -f "$DEF" ] && ! cmp -s /etc/ssh/sshd_config "$DEF" && prob "reinfection: /etc/ssh/sshd_config is no longer the Debian file ($(sshd_desc))" ;;
    esac
    case "$(prl)" in no*) ;; *) prob "SSH lets root log in again ($(prl))" ;; esac
    JS=$(journalctl -u ssh --since "$REFT" --no-pager 2>/dev/null)
    n=$(echo "$JS" | grep -c 'Accepted [a-z-]* for mother ')
    [ "$n" -gt 0 ] && prob "reinfection: mother logged in $n times since the last run (from $(echo "$JS" | grep 'Accepted [a-z-]* for mother ' | grep -oE 'from [0-9a-f.:]+' | sort | uniq -c | awk '{printf "%s %s times; ", $3, $1}'))"
    n=$(echo "$JS" | grep -cE 'Accepted [a-z-]+ for (aptusr|root) ')
    [ "$n" -gt 0 ] && prob "logins as aptusr or root since the last run: $n"
    n=$(echo "$JS" | grep -cE 'mother.*(not allowed|expired|Failed password)|(not allowed|expired|Failed password).*mother')
    [ "$n" -gt 0 ] && note "$n refused logins of mother since the last run (from $(echo "$JS" | grep -E 'mother' | grep -oE 'from [0-9a-f.:]+|rhost=[0-9a-f.:]+' | sed 's/rhost=/from /' | sort | uniq -c | awk '{printf "%s %s; ", $3, $1}')): someone still tries the password of mother and is refused"
    x=$(journalctl --since "$REFT" --no-pager 2>/dev/null | grep -oE 'new user: name=[^,]+' | cut -d= -f2 | sort -u | while read -r u; do
            [ "$u" = wazuh ] && wz_pkg && continue
            printf '%s ' "$u"
        done)
    [ -n "$x" ] && prob "accounts created since the last run: $x"
    SUL=$(journalctl _COMM=sudo --since "$REFT" --no-pager 2>/dev/null | grep 'COMMAND=')
    n=$(echo "$SUL" | grep -cE ' (mother|aptusr) : ')
    [ "$n" -gt 0 ] && prob "sudo used by mother or aptusr since the last run: $n times"
    x=$(echo "$SUL" | grep -E ' root : ' | grep -vE 'state_[a-z0-9]+\.sh|incident\.sh|state\.sh|xdg-user-dir DESKTOP' | sed -E 's/.*COMMAND=//' | mask | cut -c1-70 | sort | uniq -c | sort -rn | head -n 3 | awk '{$1=$1; print}' | tr '\n' ';')
    [ -n "$x" ] && note "sudo started from a root shell since the last run (yours?): $x"
    x=$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/systemd/system /etc/sudoers.d /root/.ssh /home/*/.ssh -xdev -type f -newermt "$REFT" 2>/dev/null \
        | grep -v '/known_hosts' | while read -r f; do dpkg -S "$f" >/dev/null 2>&1 || printf '%s ' "$f"; done)
    [ -n "$x" ] && prob "files added or changed since the last run, not from a package: $x"
    x=$(find /tmp /var/tmp /dev/shm -xdev -type f -perm -u+x -newermt "$REFT" 2>/dev/null | grep -v '/state_[a-z0-9]*\.sh$' | head -n 10 | tr '\n' ' ')
    [ -n "$x" ] && prob "programs put in /tmp, /var/tmp or /dev/shm since the last run: $x"
    [ "$(stat -c %Y /etc/crontab)" -gt "$(stat -c %Y "$PREVLOG")" ] && note "/etc/crontab was changed after the last run (now: $(cnt -E "$KP" /etc/crontab) lines of the attack, $(other_cron | grep -c .) unknown lines)"
else
    echo "   No earlier cleaning of this machine: only the things that are not ours are checked."
fi
n=$(ss -Htn 2>/dev/null | grep -c '10\.222\.0\.86'); [ "$n" -gt 0 ] && prob "connections to the server of ice: $n"

echo "   -- regreat and power-offs (poweroff -f leaves no shutdown line in the log: the boots are counted instead)"
x=$(find / -xdev -name 'regreat*' -not -path '/root/quarantine-*' -not -path '/root/evidence*' -not -path '/root/fixes-backup-*' -not -path '/proc/*' 2>/dev/null | tr '\n' ' ')
[ -n "$x" ] && prob "reinfection: regreat found on the disk: $x"
x=$(grep -rlsE 'poweroff|shutdown +-[hP]|halt +-p|systemctl +(poweroff|halt)' /etc/crontab /etc/cron.d /etc/cron.hourly /var/spool/cron /usr/local/bin /usr/local/sbin /tmp /var/tmp /dev/shm 2>/dev/null | grep -vE '/state_[a-z0-9]+\.sh$' | tr '\n' ' ')
[ -n "$x" ] && prob "files that power the machine off, outside the packages: $x"
for f in $UNKNOWN; do [ -f "$f" ] && grep -qsE 'poweroff|shutdown|halt' "$f" && prob "program not from a package that powers off: $f"; done
x=$(find /etc/systemd/system /usr/local/lib/systemd -xdev -type f \( -name '*.timer' -o -name '*.service' \) 2>/dev/null | while read -r f; do dpkg -S "$f" >/dev/null 2>&1 || printf '%s ' "$f"; done)
[ -n "$x" ] && note "systemd units not from a package: $x (check that they are ours)"
x=$(systemctl list-timers --all --no-legend --no-pager 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i ~ /\.timer$/) print $i}' | while read -r t; do fp=$(systemctl show -p FragmentPath --value "$t" 2>/dev/null); [ -n "$fp" ] && ! dpkg -S "$fp" >/dev/null 2>&1 && printf '%s(%s) ' "$t" "$fp"; done)
[ -n "$x" ] && prob "timers not from a package: $x"
p "up since" "$(uptime -s)"
BOOTS=$(journalctl --list-boots --no-pager 2>/dev/null | awk 'NF>=8 && $1 ~ /^-?[0-9]+$/ {print $3" "$4" "$5"|"$7" "$8" "$9}')
echo "$BOOTS" | tail -n 5 | while IFS='|' read -r b e; do [ -n "$b" ] && echo "     boot from $b to $e"; done
if [ -n "$REFT" ]; then
    RS=$(date -d "$REFT" +%s); n=0; k=0; i=0
    echo "$BOOTS" | grep . > "$W/boots"; L=$(grep -c . "$W/boots")
    while IFS='|' read -r b e; do
        i=$((i + 1))
        bt=$(date -d "$(echo "$b" | awk '{print $2" "$3}')" +%s 2>/dev/null) || continue
        et=$(date -d "$(echo "$e" | awk '{print $2" "$3}')" +%s 2>/dev/null) || et=0
        [ "$bt" -gt "$RS" ] && n=$((n + 1))
        if [ "$i" -lt "$L" ] && [ "$et" -gt "$RS" ]; then
            case "$(echo "$e" | awk '{print $3}' | cut -d: -f2)" in 42|43) k=$((k + 1)) ;; esac
        fi
    done < "$W/boots"
    [ "$n" -gt 0 ] && prob "the machine was started $n times since the last run ($REFT): powered off or restarted"
    [ "$k" -gt 0 ] && prob "reinfection: $k sessions ended at :42 or :43 since the last run, the minute of regreat"
fi
x=$(journalctl --since "-3h" --no-pager 2>/dev/null | grep -iE 'avahi|cups-browsed' | tail -n 3 | cut -c1-110 | tr '\n' ';')
[ -n "$x" ] && note "mDNS (avahi, port 5353) in the last 3 hours, the packets to 224.0.0.251 seen by pfSense: $x"
echo "   -- things that are not ours"
for f in $UNKNOWN; do [ -e "$f" ] && prob "program not from a package: $f ($(finfo "$f"))"; done
for u in $(awk -F: '($3==0 || ($3>=1000 && $3<60000)) && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd); do
    case " root user sender receiver mother " in *" $u "*) continue ;; esac
    [ "$(passwd -S "$u" 2>/dev/null | awk '{print $2}')" = P ] && prob "account that is not ours and can log in: $u ($(acc "$u"))"
done
x=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' '); [ -n "$x" ] && prob "accounts with uid 0 besides root: $x"
case "$PROFILE" in
    welcome) OKP="22 25 80 443 587 993 631 5355" ;;
    ns1)     OKP="22 53 631 5355" ;;
    test)    OKP="22 25 53 631 5355" ;;
    test2)   OKP="22 25 631 5355" ;;
    siem)    OKP="22 443 631 1514 1515 5355 9200 9300 55000" ;;
    *)       OKP="22 631 5355" ;;
esac
for x in $(ss -Htlnp 2>/dev/null | awk '{a=$4; p=a; sub(/.*:/, "", p); h=a; sub(/:[^:]*$/, "", h); if (h !~ /^(127\.|\[::1\]|\[::ffff:127\.)/) {split($6, b, "\""); print p "/" b[2]}}' | sort -u); do
    case " $OKP " in *" ${x%%/*} "*) ;; *) prob "port ${x%%/*} open on the network, not expected on $PROFILE (program ${x#*/})" ;; esac
done
x=$(for pp in /proc/[0-9]*; do e=$(readlink "$pp/exe" 2>/dev/null) || continue; case "$e" in /tmp/*|/var/tmp/*|/dev/shm/*) printf '%s (pid %s) ' "$e" "${pp#/proc/}" ;; esac; done)
[ -n "$x" ] && prob "programs running from /tmp, /var/tmp or /dev/shm: $x"
x=$(ps -eo pid=,args= 2>/dev/null | grep -E '^ *[0-9]+ +((/usr)?/bin/)?((sh|bash|dash|python[0-9.]*|perl|expect) +)?(/tmp|/var/tmp|/dev/shm)/' | grep -vE 'state_[a-z0-9]+\.sh' | awk '{$1=$1; print}' | cut -c1-80 | tr '\n' ';')
[ -n "$x" ] && prob "processes started from /tmp, /var/tmp or /dev/shm: $x"
n=$(( $(root_keys) - $(cnt 'walid@group9\.umons' /root/.ssh/authorized_keys) )); [ "$n" -gt 0 ] && prob "SSH keys of root besides the attacker key: $n (check that they are ours)"
for f in /home/*/.ssh/authorized_keys*; do [ -s "$f" ] && note "SSH keys in $f: $(grep -c . "$f") (check that they are ours)"; done
[ -s /etc/ld.so.preload ] && prob "/etc/ld.so.preload is present (a way to hide programs)"
x=$(ls /etc/sudoers.d 2>/dev/null | grep -vx README | tr '\n' ' '); [ -n "$x" ] && note "files in /etc/sudoers.d: $x (check that they are ours)"
[ -s "$W/problems" ] || echo "   no problem found."

# ---------- 2. mother
step "lock the account mother"
if ! getent passwd mother >/dev/null; then
    echo "   mother does not exist on this machine."
    res "lock mother" "nothing to do (absent)"
elif locked mother; then
    echo "   Found: $(acc mother)"
    res "lock mother" "nothing to do (already locked, expired, not admin)"
else
    echo "   Found: $(acc mother); SSH logins today: $(mlog)"
    why "mother is the administrator account of the course template; its password is in clear text in the code of ice, which uses it to enter every VM by SSH and to become root with sudo (MITRE T1078 valid accounts, T1021.004 SSH, T1548.003 sudo). Locked and expired, it is refused in every way (password, key, sudo, cron); out of sudo; its open sessions are closed. ice on the other VMs cannot come in any more."
    echo "   Commands: usermod -L -e 1 mother; gpasswd -d mother sudo; pkill -KILL -u mother"
    if ask "Lock mother now?"; then
        run "usermod -L -e 1 mother"
        for g in sudo admin wheel; do
            id -nG mother | tr ' ' '\n' | grep -qx "$g" && run "gpasswd -d mother $g"
        done
        run "pkill -KILL -u mother; true"
        echo "   Check: $(acc mother)"
        if locked mother; then res "lock mother" "done (password L, expired, not admin)"; else res "lock mother" "FAILED, see above"; fi
    else
        res "lock mother" "skipped (N)"
    fi
fi

# ---------- 3. cron
step "remove the persistence from cron"
HITS=$(grep -cE "$KP" /etc/crontab 2>/dev/null)
UHITS=$(ucron_hits)
CFILES=$(cronfiles_hits | tr '\n' ' ')
if [ "${HITS:-0}" -eq 0 ] && [ "$UHITS" -eq 0 ] && [ -z "$CFILES" ]; then
    res "cron: lines of the attack" "nothing to do (none)"
else
    echo "   /etc/crontab, lines of the attack (count, line):"
    grep -E "$KP" /etc/crontab | sort | uniq -c | sed 's/^/     /'
    [ "$UHITS" -gt 0 ] && for f in /var/spool/cron/crontabs/*; do grep -HE "$KP" "$f" 2>/dev/null | sed 's/^/     personal: /'; done
    [ -n "$CFILES" ] && echo "     cron files: $CFILES"
    why "ice made itself persistent in cron (MITRE T1053.003): every hour at :30 it starts ice again; at 01:45 renicer (as mother) puts back aptusr and the SSH configuration; at 01:15 resizer (as root) puts back the attacker key. As long as these lines exist, everything removed comes back the next night."
    echo "   Commands: cp -a /etc/crontab $B/crontab; sed -i -E '\\#<lines of ice, renicer, resizer, regreat>#d' /etc/crontab"
    if ask "Remove these lines (copies first in $B)?"; then
        ok=yes
        if [ "${HITS:-0}" -gt 0 ]; then
            noimm /etc/crontab
            run "cp -a /etc/crontab $B/crontab" && run "sed -i -E '\\#$KP#d' /etc/crontab" || ok=no
            echo "   Removed $(( $(grep -c . $B/crontab) - $(grep -c . /etc/crontab) )) lines; /etc/crontab now:"
            grep -vE '^[[:space:]]*(#|$)' /etc/crontab | sed 's/^/     /'
        fi
        for f in /var/spool/cron/crontabs/*; do
            [ -f "$f" ] && grep -qE "$KP" "$f" || continue
            u=$(basename "$f")
            run "cp -a $f $B/crontab-of-$u" || { ok=no; continue; }
            if crontab -l -u "$u" 2>/dev/null | grep -vE "$KP" | grep -qvE '^[[:space:]]*(#|$)'; then
                crontab -l -u "$u" | grep -vE "$KP" > "$W/ct.$u"
                run "crontab -u $u $W/ct.$u" || ok=no
            else
                run "crontab -r -u $u" || ok=no
            fi
        done
        for f in $CFILES; do
            run "cp -a $f $Q/$(flat "$f") && rm -f $f" && echo "cron file  $f  -> $Q/$(flat "$f")" >> "$Q/MANIFEST" || ok=no
        done
        left=$(( $(cnt -E "$KP" /etc/crontab) + $(ucron_hits) + $(cronfiles_hits | grep -c .) ))
        if [ "$ok" = yes ] && [ "$left" -eq 0 ]; then res "cron: lines of the attack" "done (none left)"
        else res "cron: lines of the attack" "FAILED: $left lines left, see above"; fi
    else
        res "cron: lines of the attack" "skipped (N)"
    fi
fi
OTHER=$(other_cron)
if [ -n "$OTHER" ]; then
    echo "   Other lines in /etc/crontab that are not from Debian (decide one by one; on 2026-12-02 there were none):"
    for n in $(echo "$OTHER" | cut -d: -f1 | sort -rn); do
        echo "     line $n: $(sed -n "${n}p" /etc/crontab)"
        if ask "Remove line $n (copy in $B)?"; then
            [ -f "$B/crontab.before-other" ] || cp -a /etc/crontab "$B/crontab.before-other"
            run "sed -i '${n}d' /etc/crontab" && res "cron: other line $n" "removed"
        else
            res "cron: other line $n" "kept"
        fi
    done
fi

# ---------- 4. processes
step "stop the programs of the attack that are running"
PL=$(procs)
MU=$(ps -o pid= -u mother 2>/dev/null | grep -c .; true)
AU=$(ps -o pid= -u aptusr 2>/dev/null | grep -c .; true)
if [ -z "$PL" ] && [ "${MU:-0}" -eq 0 ] && [ "${AU:-0}" -eq 0 ]; then
    res "programs running" "nothing to do (none; zombies: $(zombies))"
else
    [ -n "$PL" ] && echo "$PL" | cut -c1-150 | sed 's/^/     /'
    echo "     processes of mother: ${MU:-0}, of aptusr: ${AU:-0}"
    why "the copies of ice keep running as root even without the cron lines: every hour they look for other machines (expect scripts poiuytre and poiuytree with the password of mother) and ask the server of ice for new orders (MITRE T1018, T1071.001)."
    echo "   Commands: pkill -KILL -f '<ice, poiuytre, renicer, resizer, regreat, server of ice>'; pkill -KILL -u mother; pkill -KILL -u aptusr"
    if ask "Stop them now?"; then
        run "pkill -KILL -f '$PP'; pkill -KILL -u mother; pkill -KILL -u aptusr; true"
        sleep 2
        left=$(procs | grep -c .)
        if [ "$left" -eq 0 ]; then res "programs running" "done (none left; zombies: $(zombies), they go with their parent)"
        else procs | sed 's/^/     still: /'; res "programs running" "FAILED: $left still running"; fi
    else
        res "programs running" "skipped (N)"
    fi
fi

# ---------- 5. files into quarantine
step "move the files of the attack into quarantine"
FOUND=
for f in $KF $CRONPROGS; do
    [ -f "$f" ] || continue
    case " $FOUND " in *" $f "*) ;; *) FOUND="$FOUND $f" ;; esac
done
if [ -z "$FOUND" ]; then
    res "files of the attack" "nothing to do (none)"
else
    for f in $FOUND; do p "$f" "$(finfo "$f")"; done
    why "programs and files of the attack: ice.py and ice2.py (the worm), renicer and resizer (backdoors of 11-19 and 11-22), regreat (poweroff), poiuytre and poiuytree (expect scripts with the password of mother, used to spread), next.py, 22_cfg, .superfun, .test (files of ice) (MITRE T1105). They are moved, not deleted: they are evidence (sha256 in MANIFEST), readable only by root, no longer executable."
    echo "   Commands, for each file: sha256sum <file> >> $Q/MANIFEST; mv <file> $Q/; chmod 600 $Q/<file>"
    if ask "Move these $(echo $FOUND | wc -w) files into $Q?"; then
        ok=yes
        noimm $FOUND
        for f in $FOUND; do
            d=$Q/$(flat "$f")
            echo "$(sha256sum "$f" | cut -d' ' -f1)  $f  $(stat -c '%s bytes %y' "$f" | cut -d. -f1)  -> $d" >> "$Q/MANIFEST"
            run "mv $f $d && chmod 600 $d" || ok=no
        done
        for f in $FOUND; do [ -e "$f" ] && ok=no; done
        if [ "$ok" = yes ]; then res "files of the attack" "done ($(echo $FOUND | wc -w) files in quarantine)"
        else res "files of the attack" "FAILED: some files are still in place"; fi
    else
        res "files of the attack" "skipped (N)"
    fi
fi
for f in $LOCKS; do
    [ -e "$f" ] && [ ! -e "$Q/$(flat "$f")" ] && cp -a "$f" "$Q/$(flat "$f")" 2>/dev/null
done
x=$(ls -d $LOCKS 2>/dev/null | tr '\n' ' ')
[ -n "$x" ] && echo "   The locks of ice ($x) stay in place, a copy is in the quarantine: while they exist, a new copy of ice stops by itself (until the next reboot)."
for f in $UNKNOWN; do
    [ -f "$f" ] || continue
    echo "   Program not from a Debian package, not known as part of the attack: $f"
    echo "     $(finfo "$f")"
    echo "     first line: $(head -c 300 "$f" | head -n 1 | tr -cd '[:print:]' | cut -c1-100)"
    if ask "Move $f into quarantine too? (only if nobody of the team installed it)"; then
        d=$Q/$(flat "$f")
        echo "$(sha256sum "$f" | cut -d' ' -f1)  $f  $(stat -c '%s bytes %y' "$f" | cut -d. -f1)  -> $d" >> "$Q/MANIFEST"
        run "mv $f $d && chmod 600 $d" && res "unknown program $f" "moved into quarantine"
    else
        res "unknown program $f" "kept (to check)"
    fi
done

# ---------- 6. accounts
step "remove the backdoor account aptusr"
if ! getent passwd aptusr >/dev/null; then
    res "account aptusr" "nothing to do (absent)"
else
    echo "   Found: $(acc aptusr); created: $(journalctl --since 2026-11-01 -o short-iso --no-pager 2>/dev/null | grep -m1 'new user: name=aptusr,' | cut -c1-19)"
    echo "   Logins as aptusr (whole journal): $(journalctl -u ssh --no-pager 2>/dev/null | grep -c 'Accepted [a-z-]* for aptusr ')"
    why "aptusr (uid 999 among the system accounts, administrator, password in clear text in renicer) was created on 2026-11-19 by an order of ice and put back every night by renicer: a second administrator for the attacker (MITRE T1136.001 create account, T1098 account manipulation). Never used to log in, but a ready entrance. Its lines of passwd, shadow and group are saved first."
    echo "   Commands: getent passwd aptusr > $B/aptusr.passwd; grep '^aptusr:' /etc/shadow > $B/aptusr.shadow; pkill -KILL -u aptusr; userdel aptusr"
    if ask "Remove aptusr now?"; then
        noimm /etc/passwd /etc/shadow /etc/group /etc/gshadow
        getent passwd aptusr > "$B/aptusr.passwd"
        grep '^aptusr:' /etc/shadow > "$B/aptusr.shadow"
        grep -E '(^aptusr:|[:,]aptusr(,|$))' /etc/group > "$B/aptusr.group"
        run "pkill -KILL -u aptusr; sleep 1; userdel aptusr"
        if getent passwd aptusr >/dev/null; then res "account aptusr" "FAILED: still there"
        else res "account aptusr" "done (removed; sudo now: $(getent group sudo | cut -d: -f4))"; fi
    else
        res "account aptusr" "skipped (N)"
    fi
fi
# other accounts: only those with a login shell, created since 11-01, not known
for u in $NEWUSERS; do
    case "$u" in aptusr|mother) continue ;; esac
    getent passwd "$u" >/dev/null || continue
    sh_=$(getent passwd "$u" | cut -d: -f7)
    case "$sh_" in */nologin|*/false|*/sync|'') continue ;; esac
    locked "$u" && continue
    note=""
    case "$u" in sender|receiver) note=" (test user of the mail: sender on test and receiver on test-2 were created on 2026-11-10 at 08:53:54 and 08:54:02, 8 s apart, without sudo; probably ours, ask Fabio)" ;; esac
    echo "   Account created since 11-01 with a shell: $u: $(acc "$u")$note"
    if ask "Lock $u (reversible: usermod -U -e '' $u)?"; then
        run "usermod -L -e 1 $u; pkill -KILL -u $u; true" && res "account $u" "locked"
    else
        res "account $u" "kept"
    fi
done
for u in $(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd); do
    echo "   ACCOUNT WITH UID 0 (a second root): $u: $(acc "$u")"
    if ask "Lock $u?"; then run "usermod -L -e 1 $u" && res "uid 0 account $u" "locked"; else res "uid 0 account $u" "kept (to check)"; fi
done

# ---------- 7. keys and sudo rules
step "remove the attacker key and the sudo rules of the attacker"
KF_W=
for f in $(keyfiles); do grep -q 'walid@group9\.umons' "$f" 2>/dev/null && KF_W="$KF_W $f"; done
if [ -z "$KF_W" ]; then
    res "attacker key" "nothing to do (none)"
else
    for f in $KF_W; do
        grep -n 'walid@group9\.umons' "$f" | awk -v f="$f" '{print "     " f ": line " $1 " " substr($2,1,22) "... " $NF}' FS=' '
    done
    why "resizer (cron 01:15, root) writes this key into the keys of root every night; with an empty sshd_config SSH runs on built-in defaults, where root may log in with a key without a password (MITRE T1098.004 SSH authorized keys). The comment walid@group9.umons is free text written by the attacker, not a proof of who he is."
    echo "   Commands, for each file: cp -a <file> $B/; sed -i '/walid@group9\\.umons/d' <file>"
    if ask "Remove the key from$KF_W?"; then
        ok=yes
        noimm $KF_W
        for f in $KF_W; do
            run "cp -a $f $B/$(flat "$f") && sed -i '/walid@group9\\.umons/d' $f" || ok=no
        done
        if [ "$ok" = yes ] && [ "$(walid_hits)" -eq 0 ]; then res "attacker key" "done (removed)"
        else res "attacker key" "FAILED: $(walid_hits) left"; fi
    else
        res "attacker key" "skipped (N)"
    fi
fi
if [ "$(root_keys)" -gt 0 ]; then
    echo "   Other keys of root (type, start, comment):"
    awk '!/^#/ && NF {print "     " $1 " " substr($2,1,16) "... " $NF}' /root/.ssh/authorized_keys
    if ask "Remove ALL the other keys of root too? (only if nobody of the team added them)"; then
        [ -f "$B/root_.ssh_authorized_keys" ] || cp -a /root/.ssh/authorized_keys "$B/root_.ssh_authorized_keys"
        run ": > /root/.ssh/authorized_keys" && res "other keys of root" "removed"
    else
        res "other keys of root" "kept"
    fi
fi
SUD=$(grep -lE 'mother|aptusr' /etc/sudoers.d/* 2>/dev/null | tr '\n' ' ' | sed 's/ $//')
grep -nE '^[^#]*(mother|aptusr)' /etc/sudoers 2>/dev/null | sed 's/^/     line in \/etc\/sudoers (change it by hand with visudo if you want): /'
if [ -z "$SUD" ]; then
    res "sudo rules for mother/aptusr" "nothing to do (no file in /etc/sudoers.d)"
else
    for f in $SUD; do echo "     $f:"; grep -vE '^[[:space:]]*(#|$)' "$f" | sed 's/^/       /'; done
    why "a sudo rule for mother or aptusr gives them root again if the account is ever unlocked. The files are moved into the quarantine, then visudo -c checks that sudo still works; if not, they are put back."
    if ask "Move $SUD into the quarantine?"; then
        for f in $SUD; do
            echo "sudoers  $f  -> $Q/$(flat "$f")" >> "$Q/MANIFEST"
            run "mv $f $Q/$(flat "$f")"
        done
        if visudo -c >/dev/null 2>&1; then res "sudo rules for mother/aptusr" "done (moved, visudo -c OK)"
        else
            for f in $SUD; do mv "$Q/$(flat "$f")" "$f"; done
            res "sudo rules for mother/aptusr" "FAILED: visudo -c not OK, files put back"
        fi
    else
        res "sudo rules for mother/aptusr" "kept"
    fi
fi

# ---------- 8. SSH configuration
step "put back a clean SSH configuration"
p "/etc/ssh/sshd_config" "$(sshd_desc)"
p "effective settings" "$(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|usepam) ' | tr '\n' ' ')"
for f in /etc/ssh/sshd_config.d/*; do
    [ -f "$f" ] || continue
    [ "$f" = "$DROPIN" ] && continue
    dpkg -S "$f" >/dev/null 2>&1 && continue
    echo "   drop-in not from a package: $f ($(stat -c '%s bytes, %y' "$f" | cut -d. -f1)):"
    grep -vE '^[[:space:]]*(#|$)' "$f" | sed 's/^/       /'
    if ask "Move $f into the quarantine? (only if nobody of the team wrote it)"; then
        echo "sshd drop-in  $f  -> $Q/$(flat "$f")" >> "$Q/MANIFEST"
        run "mv $f $Q/$(flat "$f")" && res "SSH drop-in $f" "moved into quarantine"
    else
        res "SSH drop-in $f" "kept"
    fi
done
CHANGED=no
if [ ! -f "$DEF" ]; then
    res "sshd_config" "NOT DONE: $DEF missing (tell Claude)"
elif cmp -s /etc/ssh/sshd_config "$DEF"; then
    res "sshd_config" "nothing to do (already the Debian default)"
else
    why "renicer replaced /etc/ssh/sshd_config with a file of the server of ice (on test-2 it arrived, 3425 bytes; behind pfSense the download is blocked, so the file is empty). Empty, SSH runs on built-in defaults: no PAM, root allowed with a key, so the attacker key works (MITRE T1098.004). We put back the file of the installed package ($DEF): UsePAM yes and the drop-in folder."
    echo "   Commands: cp -a /etc/ssh/sshd_config $B/sshd_config; install -m 644 $DEF /etc/ssh/sshd_config"
    if ask "Put back the Debian sshd_config?"; then
        noimm /etc/ssh/sshd_config
        run "cp -a /etc/ssh/sshd_config $B/sshd_config && install -m 644 $DEF /etc/ssh/sshd_config" && CHANGED=yes
        [ "$CHANGED" = yes ] && res "sshd_config" "replaced by the Debian default (to check below)" || res "sshd_config" "FAILED to copy"
    else
        res "sshd_config" "skipped (N)"
    fi
fi
if case "$(prl)" in no*) true ;; *) false ;; esac; then
    res "PermitRootLogin no" "nothing to do (already no)"
elif ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    res "PermitRootLogin no" "NOT DONE: this sshd_config does not read /etc/ssh/sshd_config.d (put back the Debian file first)"
elif [ ! -f "$DROPIN" ]; then
    why "with PermitRootLogin no nobody can log in as root over SSH, with any key or password: the backdoor of resizer can never work again, even if a key comes back. We always enter as user and use sudo."
    printf '   Command: %s\n' "printf 'PermitRootLogin no\\n' > $DROPIN"
    if ask "Forbid root logins over SSH (PermitRootLogin no)?"; then
        mkdir -p /etc/ssh/sshd_config.d
        run "printf '# Group 4, disinfection of 2026-12-05: no root login over SSH (attacker key of resizer)\\nPermitRootLogin no\\n' > $DROPIN && chmod 644 $DROPIN" && CHANGED=yes
        res "PermitRootLogin no" "written in $DROPIN (to check below)"
    else
        res "PermitRootLogin no" "skipped (N)"
    fi
fi
if [ "$CHANGED" = yes ]; then
    [ -d /run/sshd ] || mkdir -p -m 0755 /run/sshd
    if run "sshd -t"; then
        UNIT=ssh; systemctl cat ssh.service >/dev/null 2>&1 || UNIT=sshd
        if ! systemctl is-active --quiet "$UNIT" && ! systemctl is-active --quiet ssh.socket; then
            res "SSH restarted" "not needed: SSH is off, the new configuration is used when it is turned on"
        else
        run "systemctl restart $UNIT"
        sleep 1
        if systemctl is-active --quiet "$UNIT" || systemctl is-active --quiet ssh.socket; then res "SSH restarted" "done: $(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|usepam) ' | tr '\n' ' ')"
        else res "SSH restarted" "FAILED: $UNIT not active (use the console; backup in $B)"; fi
        fi
        [ -f "$DROPIN" ] && { [ "$(prl)" = no ] && res "root over SSH" "refused (permitrootlogin no)" || res "root over SSH" "FAILED: still $(prl)"; }
    else
        echo "   The new configuration is not valid: putting back the previous one, SSH not restarted."
        [ -f "$B/sshd_config" ] && cp -a "$B/sshd_config" /etc/ssh/sshd_config
        rm -f "$DROPIN"
        res "SSH configuration" "FAILED: sshd -t not OK, previous files put back"
    fi
fi

# ---------- clock: the same time server on every machine (weakness W28)
step "clock: time synchronisation (NTP)"
NTPSRV=10.4.255.254
TSD=/etc/systemd/timesyncd.conf.d/group4.conf
# chrony removed by an earlier version of this script (2026-12-05, it installed systemd-timesyncd): put it back as it was
APTH=/var/log/apt/history.log
if ! dpkg-query -W -f='${Status}' chrony 2>/dev/null | grep -q 'install ok installed' \
   && grep -A4 'Commandline: apt-get install -y -q systemd-timesyncd' "$APTH" 2>/dev/null | grep -q 'Remove: .*chrony'; then
    echo "   chrony, the time service of this system, was removed on $(grep -B1 'Commandline: apt-get install -y -q systemd-timesyncd' "$APTH" | sed -n 's/^Start-Date: *//p' | tail -n 1) by an earlier version of this script (it installed systemd-timesyncd)."
    why "put the system back as it was: chrony is the time service chosen by this system. Installing it removes systemd-timesyncd again; its configuration in /etc/chrony was kept on the disk, so it comes back the same."
    echo "   Commands: apt-get install -y chrony; rm $TSD (copy in $B)"
    if ask "Put chrony back as it was?"; then
        run "DEBIAN_FRONTEND=noninteractive apt-get install -y -q chrony"
        if dpkg-query -W -f='${Status}' chrony 2>/dev/null | grep -q 'install ok installed'; then
            [ -f "$TSD" ] && { cp -a "$TSD" "$B/$(flat "$TSD")"; rm -f "$TSD"; }
            res "chrony" "put back as it was (systemd-timesyncd removed again, its file in $B)"
        else
            res "chrony" "FAILED: not installed, see above"
        fi
    else
        res "chrony" "not put back (N)"
    fi
fi
NS=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
echo "   Now: $(date '+%F %T %Z') (UTC $(date -u '+%T')); NTP service: $(timedatectl show -p NTP --value 2>/dev/null); synchronised: ${NS:-unknown}; server: $(timedatectl show-timesync -p ServerName --value 2>/dev/null)"
if [ "$NS" = yes ] && { grep -qs "^NTP=$NTPSRV" "$TSD" || grep -qs "^server $NTPSRV" /etc/chrony/sources.d/group4.sources; }; then
    res "clock" "nothing to do (synchronised with $NTPSRV)"
else
    why "the clock is not synchronised with the other machines (on 2026-12-05 the SIEM was about 18 minutes behind). The times of logs and alerts must match, otherwise an attack cannot be rebuilt and the SIEM shows events at wrong times (W28). NTP to the Internet is blocked in the course network; the course gateway $NTPSRV answers NTP (measured on 2026-11-12: about 16 s behind real time), so every machine uses it: the same time everywhere."
    if systemctl cat chrony.service >/dev/null 2>&1; then
        TS=chrony; CHS=/etc/chrony/sources.d/group4.sources
        printf '   Commands (chrony, the time service of this system): %s\n' "printf 'server $NTPSRV iburst prefer\\n' > $CHS; systemctl restart chrony"
    else
        TS=timesyncd
        printf '   Commands (systemd-timesyncd): %s\n' "printf '[Time]\\nNTP=$NTPSRV\\nRootDistanceMaxSec=30\\n' > $TSD; systemctl daemon-reload; timedatectl set-ntp true; systemctl restart systemd-timesyncd"
    fi
    if ask "Synchronise the clock with $NTPSRV now?"; then
        if [ "$TS" = chrony ]; then
            mkdir -p /etc/chrony/sources.d
            [ -f "$CHS" ] && cp -a "$CHS" "$B/$(flat "$CHS")"
            grep -qs '^sourcedir /etc/chrony/sources.d' /etc/chrony/chrony.conf || echo "   WARNING: /etc/chrony/chrony.conf does not read /etc/chrony/sources.d: the new server may be ignored."
            run "printf '# Group 4, 2026-12-05: same time server on every machine (W28)\nserver $NTPSRV iburst prefer\n' > $CHS && chmod 644 $CHS"
            run "systemctl restart chrony"
        else
            if ! systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
                run "DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd-timesyncd"
            fi
            [ -f "$TSD" ] && cp -a "$TSD" "$B/$(flat "$TSD")"
            mkdir -p /etc/systemd/timesyncd.conf.d
            run "printf '# Group 4, 2026-12-05: same time server on every machine (W28)\n[Time]\nNTP=$NTPSRV\nRootDistanceMaxSec=30\n' > $TSD && chmod 644 $TSD"
            run "systemctl daemon-reload; systemctl restart systemd-timedated 2>/dev/null; timedatectl set-ntp true; systemctl enable systemd-timesyncd 2>/dev/null; systemctl restart systemd-timesyncd"
        fi
        i=0
        while [ $i -lt 40 ] && [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != yes ]; do sleep 2; i=$((i + 2)); done
        if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then
            res "clock" "done: synchronised with $NTPSRV ($TS), now $(date '+%F %T')"
        else
            if [ "$TS" = chrony ]; then chronyc sources 2>/dev/null | tail -n 4 | sed 's/^/     /'; else timedatectl timesync-status 2>/dev/null | tail -n 8 | sed 's/^/     /'; fi
            res "clock" "NOT synchronised after 40 s ($TS; see above: the server $NTPSRV may not answer from here)"
        fi
    else
        res "clock" "skipped (N)"
    fi
fi

# ---------- welcome and ns1: Wazuh agent, so that logs, file changes and (welcome) the alerts of Suricata reach the SIEM
if [ "$PROFILE" = welcome ] || [ "$PROFILE" = ns1 ]; then
    if [ "$PROFILE" = welcome ]; then step "Wazuh agent: welcome and its Suricata report to the SIEM ($SIEM)"
    else step "Wazuh agent: ns1 reports to the SIEM ($SIEM)"; fi
    WV=$(wz_ver); WS=$(wz_st); WE=yes; [ "$PROFILE" = welcome ] && ! wz_eve && WE=no
    if [ -n "$WV" ] && [ "$WS" = connected ] && [ "$WE" = yes ]; then
        res "Wazuh agent" "nothing to do (version $WV, connected to $SIEM$([ "$PROFILE" = welcome ] && echo ', reads the alerts of Suricata'))"
    else
        why "the project asks that the IDS and the SIEM exchange their data (practical session of 2026-11-10), and today the SIEM receives nothing. The agent sends to the SIEM the logs of this machine, the changes of its system files (/etc with /etc/crontab, /usr/bin and /usr/sbin, where renicer, resizer and regreat were put) and, on welcome, every alert of Suricata ($EVE). It is the official package of Wazuh $WZV, the version of the SIEM; its sha256 must be the one listed in the signed index of Wazuh. The agent only connects out to the SIEM, TCP 1514 (events) and 1515 (enrolment): it opens no port here."
        p "agent installed" "${WV:-no}"
        p "state of the agent" "${WS:-none}"
        if [ "$PROFILE" = welcome ]; then
            if [ -f "$EVE" ]; then p "alerts of Suricata ($EVE)" "file present, $(eve_alerts) alerts in it; read by the agent: $WE"
            else p "alerts of Suricata ($EVE)" "FILE MISSING: is Suricata running? (read by the agent: $WE)"; fi
        fi
        R1=no; R2=no; wz_reach 1514 && R1=yes; wz_reach 1515 && R2=yes
        p "SIEM $SIEM reachable on TCP 1514 / 1515" "$R1 / $R2"
        if [ "$R1$R2" != yesyes ]; then
            res "Wazuh agent" "NOT DONE: the SIEM $SIEM is not reachable on TCP 1514-1515 from here. First run state_siem.sh on the SIEM (pfSense rule for the Wazuh agents, offered after its check of pfSense), then this command again"
        else
            echo "   Commands:"
            [ -z "$WV" ] && printf '     %s\n' "curl -o $W/wazuh-agent.deb $WZURL" "sha256sum $W/wazuh-agent.deb   (must be $WZH)" "WAZUH_MANAGER=$SIEM WAZUH_AGENT_NAME=$PROFILE apt-get install -y $W/wazuh-agent.deb"
            [ "$WE" = no ] && printf '     %s\n' "cp -a $OC $B/; at the end of $OC: <ossec_config><localfile><log_format>json</log_format><location>$EVE</location></localfile></ossec_config>" "/var/ossec/bin/wazuh-logcollector -t   (test of the configuration; if it fails the copy is put back)"
            printf '     %s\n' "systemctl daemon-reload; systemctl enable wazuh-agent; systemctl restart wazuh-agent"
            if ask "Install and start the Wazuh agent$([ "$WE" = no ] && echo ', reading the alerts of Suricata')?"; then
                WOK=yes
                if [ -z "$WV" ]; then
                    echo "   [$(T)] # curl -o $W/wazuh-agent.deb $WZURL"
                    if ! curl -fsS -m 300 -o "$W/wazuh-agent.deb" "$WZURL"; then
                        WOK=no; res "Wazuh agent" "FAILED: download of the package (name resolution or Internet from here?)"
                    elif [ "$(sha256sum "$W/wazuh-agent.deb" | cut -d' ' -f1)" != "$WZH" ]; then
                        WOK=no; res "Wazuh agent" "FAILED: sha256 of the package $(sha256sum "$W/wazuh-agent.deb" | cut -c1-16)... is not the expected one: not installed"
                    else
                        echo "   sha256 of the package = the one in the signed index of Wazuh ($(echo "$WZH" | cut -c1-16)...)"
                        run "WAZUH_MANAGER=$SIEM WAZUH_AGENT_NAME=$PROFILE DEBIAN_FRONTEND=noninteractive apt-get install -y -q $W/wazuh-agent.deb"
                        [ "$(wz_ver)" = "$WZV" ] || { WOK=no; res "Wazuh agent" "FAILED: package not installed, see above"; }
                    fi
                fi
                if [ "$WOK" = yes ] && [ "$WE" = no ]; then
                    cp -a "$OC" "$B/$(flat "$OC")"
                    printf '\n<!-- Group 4, %s: the alerts of Suricata go to the SIEM -->\n<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>%s</location>\n  </localfile>\n</ossec_config>\n' "$(date '+%F %T')" "$EVE" >> "$OC"
                    echo "   [$(T)] # /var/ossec/bin/wazuh-logcollector -t"
                    if /var/ossec/bin/wazuh-logcollector -t > "$W/out" 2>&1; then
                        echo "   test of the configuration: OK ($EVE added, copy of the old file in $B)"
                    else
                        tail -n 5 "$W/out" | sed 's/^/       /'
                        cp -a "$B/$(flat "$OC")" "$OC"; WOK=no
                        res "Wazuh agent" "FAILED: test of the configuration, $OC put back as it was"
                    fi
                fi
                if [ "$WOK" = yes ]; then
                    run "systemctl daemon-reload; systemctl enable wazuh-agent; systemctl restart wazuh-agent"
                    echo "   waiting for the agent to connect to the SIEM (up to 60 s)..."
                    i=0; while [ $i -lt 60 ] && [ "$(wz_st)" != connected ]; do sleep 3; i=$((i + 3)); done
                    if [ "$(wz_st)" != connected ]; then
                        grep -E 'ERROR|WARNING' /var/ossec/logs/ossec.log 2>/dev/null | tail -n 5 | cut -c1-150 | sed 's/^/     /'
                        res "Wazuh agent" "FAILED: installed but not connected after 60 s (state: $(wz_st)); see the lines above"
                    else
                        RT="version $(wz_ver), connected to $SIEM"
                        if [ "$PROFILE" = welcome ] && [ -f "$EVE" ]; then
                            RT="$RT, reads the alerts of Suricata"
                            why "a harmless test of the whole chain: the text uid=0(root) is sent from here to the DNS port of ns1 (10.4.2.10); rule 2100498 of ET Open (GPL ATTACK_RESPONSE id check returned root) matches it in any packet, so Suricata writes an alert in $EVE and the agent sends it to the SIEM. ns1 only receives an invalid DNS request and drops it."
                            if ask "Send the test alert now?"; then
                                SZ=$(stat -c %s "$EVE")
                                printf '   [%s] # %s\n' "$(T)" "timeout 5 bash -c 'exec 3<>/dev/tcp/10.4.2.10/53; printf \"uid=0(root)\\n\" >&3; sleep 1'"
                                timeout 5 bash -c 'exec 3<>/dev/tcp/10.4.2.10/53; printf "uid=0(root)\n" >&3; sleep 1' 2>/dev/null
                                i=0; n=0
                                while [ $i -lt 20 ]; do
                                    n=$(tail -c +$((SZ + 1)) "$EVE" 2>/dev/null | grep -c '"signature_id":2100498')
                                    [ "${n:-0}" -gt 0 ] && break
                                    sleep 2; i=$((i + 2))
                                done
                                if [ "${n:-0}" -gt 0 ]; then
                                    RT="$RT; test alert written by Suricata at $(T): on the SIEM 'Suricata: Alert - GPL ATTACK_RESPONSE id check returned root', agent welcome"
                                else
                                    note "Suricata did not write the test alert 2100498 in $EVE within 20 s: check that Suricata runs and that the rule is loaded (DOCUMENTATION 10.17)"
                                fi
                            fi
                        fi
                        grep -F "Analyzing file: '$EVE'" /var/ossec/logs/ossec.log 2>/dev/null | tail -n 1 | cut -c1-150 | sed 's/^/     /'
                        res "Wazuh agent" "done: $RT"
                    fi
                fi
            else
                res "Wazuh agent" "skipped (N)"
            fi
        fi
    fi
fi

# ---------- 9. only on the SIEM: SSH off
if [ "$PROFILE" = siem ]; then
    step "SIEM only: turn SSH off"
    if ss -Htln 2>/dev/null | grep -q ':22 '; then
        why "the SIEM keeps the logs of all the machines and is managed from the Proxmox console: it does not need SSH. mother came in by SSH 90 times in 14 days (guide part C4). On Ubuntu SSH is started by ssh.socket, so both units are turned off."
        echo "   Command: systemctl disable --now ssh.socket ssh.service"
        if ask "Turn SSH off on the SIEM?"; then
            run "systemctl disable --now ssh.socket ssh.service; true"
            if ss -Htln | grep -q ':22 '; then res "SIEM: SSH off" "FAILED: port 22 still open"; else res "SIEM: SSH off" "done (port 22 closed)"; fi
        else
            res "SIEM: SSH off" "skipped (N)"
        fi
    else
        res "SIEM: SSH off" "nothing to do (port 22 closed)"
    fi
fi

# ---------- SIEM only: read-only check of pfSense from here (web configurator, Diagnostics > Command Prompt)
if [ "$PROFILE" = siem ]; then
    step "SIEM only: read-only check of pfSense (VM 406) from here"
    PF=https://10.4.1.1; PFH=02ff4f1a; PFS=$W/state_pfsense.sh; J=$W/pf.cookies
    PFURL=https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_pfsense.sh
    PFXURL=https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/pf_fix.php; PFXH=54e9ead7
    why "pfSense cannot resolve Internet names (its own downloads fail), and its console has no copy and paste. This machine downloads checks/state_pfsense.sh, checks its fingerprint, logs in to the web configurator of pfSense as admin, uploads it with Diagnostics > Command Prompt > Upload File, checks the fingerprint again on pfSense, runs it and shows the result; then it offers the fixes one at a time (copy of the configuration, rule against the DMZ, rule for the Wazuh agents of the DMZ, password of admin), each asked first. The check only reads; the password is not shown and not saved."
    if ask "Check pfSense now, then fix it step by step (it asks the password of admin of pfSense)?"; then
        pcurl() { curl -sk -m 120 -c "$J" -b "$J" -e "$PF/" "$@"; }
        tok() { sed -n -e "s/.*name=['\"]__csrf_magic['\"] *value=\"\([^\"]*\)\".*/\1/p" -e 's/.*csrfMagicToken *= *"\([^"]*\)".*/\1/p' | head -n 1; }
        unhtml() { sed -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&quot;/"/g' -e "s/&#0*39;/'/g" -e 's/&amp;/\&/g'; }
        exe() {
            pcurl --data-urlencode "__csrf_magic=$TK" --data-urlencode "txtCommand=$1" --data-urlencode "submit=EXEC" "$PF/diag_command.php" > "$W/pf.html"
            awk '/Shell Output/ {f=1} f && !p && /<pre/ {p=1; sub(/.*<pre[^>]*>/, "")} p {if (index($0, "</pre>")) {sub(/<\/pre>.*/, ""); print; exit} print}' "$W/pf.html" | unhtml
        }
        pf_fallback() {
            FB=$DESK/pfsense-command-$DATE.txt
            {
                echo "If the check of pfSense from the SIEM did not work: copy the line below (one line), then in the web configurator of pfSense"
                echo "Diagnostics > Command Prompt > Execute Shell Command: paste it and press Execute (it waits up to 3 minutes)."
                echo
                printf '%s\n' 'cd /tmp; I=$(drill raw.githubusercontent.com @10.4.255.254 2>/dev/null | awk '"'"'$4=="A" {print $5; exit}'"'"'); curl -sS --resolve raw.githubusercontent.com:443:${I:-185.199.108.133} -o state_pfsense.sh https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state_pfsense.sh 2>&1; H=$(sha256 -q state_pfsense.sh); case $H in '"$PFH"'*) echo "fingerprint OK: $H" ;; *) echo "WRONG FINGERPRINT ($H): stopped"; exit 1 ;; esac; sh state_pfsense.sh > pf.txt 2>&1 & n=0; while [ $n -lt 180 ] && ! grep -q "^== End" pf.txt 2>/dev/null; do sleep 5; n=$((n+5)); done; cat pf.txt'
            } > "$FB"
            [ "$DESK" != /root ] && chown "$U" "$FB" 2>/dev/null
            echo "   The line to paste by hand is in $FB (open it with a double click and copy it)."
        }
        pf_fixes() {
            echo
            echo "   == Changes on pfSense, one at a time (each one goes into its Config History and can be restored from there)"
            if ! ask "Did you take the PVE snapshot of pfSense (VM 406)?"; then
                echo "   No changes without the snapshot: Proxmox > VM 406 > Snapshots > Take Snapshot, then run this command again."
                res "pfSense changes" "not made (no snapshot)"; return
            fi
            why "a copy of the whole configuration of pfSense before changing it, kept on this SIEM in $B (root only: it holds the password hashes of pfSense)."
            if ask "Save a copy of the pfSense configuration here?"; then
                PFB=$B/pfsense-config-$DATE.xml
                pcurl --data-urlencode "__csrf_magic=$TK" --data-urlencode "dlPath=/cf/conf/config.xml" --data-urlencode "submit=DOWNLOAD" -o "$PFB" "$PF/diag_command.php"
                h1=$(sha256sum "$PFB" 2>/dev/null | cut -d' ' -f1); h2=$(exe "sha256 -q /cf/conf/config.xml" | head -n 1)
                if [ -n "$h1" ] && [ "$h1" = "$h2" ]; then chmod 600 "$PFB"; res "pfSense: copy of the configuration" "done: $PFB ($(wc -c < "$PFB") bytes, same sha256 as on pfSense)"
                else res "pfSense: copy of the configuration" "FAILED (sha256 here ${h1:-none}, on pfSense ${h2:-none})"; fi
            else
                res "pfSense: copy of the configuration" "skipped (N)"
            fi
            PFX=$W/pf_fix.php
            if ! curl -sSf -m 30 -o "$PFX" "$PFXURL" || [ "$(sha256sum "$PFX" | cut -c1-8)" != "$PFXH" ]; then
                res "pfSense changes" "FAILED: checks/pf_fix.php not downloaded or wrong fingerprint (expected $PFXH)"; return
            fi
            pcurl -F "__csrf_magic=$TK" -F "ulfile=@$PFX;filename=pf_fix.php" -F "submit=UPLOAD" "$PF/diag_command.php" > "$W/pf.html"
            x=$(exe "sha256 -q /tmp/pf_fix.php" | head -n 1)
            case "$x" in
                "$PFXH"*) echo "   pf_fix.php uploaded to pfSense, fingerprint $(echo "$x" | cut -c1-16)... = expected $PFXH" ;;
                *) res "pfSense changes" "FAILED: pf_fix.php not on pfSense or wrong fingerprint (${x:-none})"; return ;;
            esac
            echo "   DMZ rules now (first 5: action, protocol, source -> destination port, description):"
            exe "php /tmp/pf_fix.php show" | sed 's/^/     /'
            why "welcome and ns1 (DMZ) were controlled by the attacker until today, and from the DMZ the web configurator of pfSense (10.4.2.1, ports 80 and 443) can be reached: with the weak password of admin (W36) that means the whole firewall. The new rule blocks only TCP 80-443 from the DMZ to pfSense itself; the web configurator stays reachable from the LAN (anti-lockout rule); DNS, mail and web of the DMZ do not use those ports of pfSense."
            if ask "Add the rule 'block DMZ -> This Firewall TCP 80-443' at the top of the DMZ rules?"; then
                x=$(exe "php /tmp/pf_fix.php rule")
                echo "$x" | sed 's/^/     /'
                n=$(exe "pfctl -sr | grep -c 'USER_RULE: Group 4: DMZ may not reach'" | head -n 1)
                if [ "${n:-0}" -ge 1 ] 2>/dev/null; then res "pfSense: DMZ -> web configurator" "blocked (rule loaded in pf)"
                else res "pfSense: DMZ -> web configurator" "FAILED: rule not loaded in pf (${x:-no answer})"; fi
                echo "   DMZ rules after:"
                exe "php /tmp/pf_fix.php show" | sed 's/^/     /'
            else
                res "pfSense: DMZ -> web configurator" "skipped (N)"
            fi
            why "the Wazuh agents of welcome and ns1 (DMZ) must send their logs and the alerts of Suricata to this SIEM ($SIEM, LAN), but the DMZ cannot reach the LAN. The new rule lets through only TCP 1514 (events) and 1515 (enrolment) from the DMZ to this SIEM; everything else from the DMZ to the LAN stays blocked. Then run state_welcome.sh on welcome: it installs the agent."
            if ask "Add the rule 'pass DMZ -> $SIEM TCP 1514-1515 (Wazuh agents)' at the top of the DMZ rules?"; then
                x=$(exe "php /tmp/pf_fix.php agents $SIEM")
                echo "$x" | sed 's/^/     /'
                n=$(exe "pfctl -sr | grep -c 'USER_RULE: Group 4: Wazuh agents from DMZ'" | head -n 1)
                if [ "${n:-0}" -ge 1 ] 2>/dev/null; then res "pfSense: DMZ -> SIEM 1514-1515" "allowed (rule loaded in pf)"
                else res "pfSense: DMZ -> SIEM 1514-1515" "FAILED: rule not loaded in pf (${x:-no answer})"; fi
                echo "   DMZ rules after:"
                exe "php /tmp/pf_fix.php show" | sed 's/^/     /'
            else
                res "pfSense: DMZ -> SIEM 1514-1515" "skipped (N)"
            fi
            why "the password of admin is weak and was written in clear in NOTES.md and in the chat (W36): whoever knows it controls the firewall of all our VMs. You choose the new one (at least 12 characters); it travels only inside the HTTPS connection to pfSense, it is not shown and not saved here. Then write it in NOTES.md only and tell Fabio."
            if ask "Change the password of admin of pfSense now?"; then
                stty -echo 2>/dev/null; printf '   >> New password of admin (at least 12 characters, not shown): '; read -r P1 || P1=; echo
                printf '   >> The same again (not shown): '; read -r P2 || P2=; stty echo 2>/dev/null; echo
                if [ "$P1" != "$P2" ] || [ ${#P1} -lt 12 ]; then
                    res "pfSense: password of admin" "NOT changed (the two do not match, or shorter than 12 characters)"
                else
                    ( umask 077; printf '%s\n' "$P1" > "$W/pf_newpw" )
                    pcurl -F "__csrf_magic=$TK" -F "ulfile=@$W/pf_newpw;filename=pf_newpw" -F "submit=UPLOAD" "$PF/diag_command.php" > "$W/pf.html"
                    rm -f "$W/pf_newpw"
                    x=$(exe "php /tmp/pf_fix.php password" | head -n 1)
                    echo "     $x"
                    pcurl -o /dev/null "$PF/index.php?logout"; rm -f "$J"
                    TK=$(pcurl "$PF/" | tok)
                    pcurl -o /dev/null --data-urlencode "__csrf_magic=$TK" --data-urlencode "usernamefld=admin" --data-urlencode "passwordfld=$P1" --data-urlencode "login=Sign In" "$PF/"
                    pcurl "$PF/diag_command.php" > "$W/pf.html"
                    if [ "$x" = "PASSWORD CHANGED" ] && ! grep -q 'usernamefld' "$W/pf.html"; then
                        TK=$(tok < "$W/pf.html")
                        res "pfSense: password of admin" "changed, new login with it OK: write it in NOTES.md only"
                    else
                        res "pfSense: password of admin" "FAILED or not verified (${x:-no answer}): the old one may still be valid"
                    fi
                fi
                P1=; P2=
            else
                res "pfSense: password of admin" "skipped (N)"
            fi
            exe "rm -f /tmp/pf_fix.php /tmp/state_pfsense.sh" > /dev/null
            printf '   Check from the console of welcome (DMZ): %s   (expected 000: blocked)\n' "curl -sk -m 5 -o /dev/null -w '%{http_code}\n' https://10.4.2.1/"
        }
        PFOK=no
        if ! curl -sSf -m 30 -o "$PFS" "$PFURL"; then
            res "pfSense check" "FAILED: download of state_pfsense.sh from GitHub"
        elif [ "$(sha256sum "$PFS" | cut -c1-8)" != "$PFH" ]; then
            res "pfSense check" "FAILED: wrong fingerprint of state_pfsense.sh ($(sha256sum "$PFS" | cut -c1-8), expected $PFH): stopped"
        else
            echo "   state_pfsense.sh downloaded, fingerprint $(sha256sum "$PFS" | cut -c1-16)... = expected $PFH"
            stty -echo 2>/dev/null; printf '   >> Password of admin of pfSense (not shown, not saved): '
            read -r PW || PW=; stty echo 2>/dev/null; echo
            TK=$(pcurl "$PF/" | tok)
            if [ -z "$TK" ]; then
                res "pfSense check" "FAILED: no answer from the web configurator $PF"
            else
                pcurl -o /dev/null --data-urlencode "__csrf_magic=$TK" --data-urlencode "usernamefld=admin" --data-urlencode "passwordfld=$PW" --data-urlencode "login=Sign In" "$PF/"
                PW=
                pcurl "$PF/diag_command.php" > "$W/pf.html"
                if grep -q 'usernamefld' "$W/pf.html"; then
                    res "pfSense check" "FAILED: login refused (wrong password?)"
                else
                    TK=$(tok < "$W/pf.html")
                    pcurl -F "__csrf_magic=$TK" -F "ulfile=@$PFS;filename=state_pfsense.sh" -F "submit=UPLOAD" "$PF/diag_command.php" > "$W/pf.html"
                    if ! grep -q 'state_pfsense.sh' "$W/pf.html"; then
                        res "pfSense check" "FAILED: upload refused by the web configurator"
                    else
                        x=$(exe "sha256 -q /tmp/state_pfsense.sh")
                        case "$x" in
                            "$PFH"*)
                                echo "   uploaded to pfSense, fingerprint there: $(echo "$x" | cut -c1-16)... = expected $PFH"
                                exe "nohup sh /tmp/state_pfsense.sh > /tmp/pf.txt 2>&1 &" > /dev/null
                                echo "   running on pfSense, waiting for the result (up to 4 minutes)..."
                                i=0; OUT=
                                while [ $i -lt 240 ]; do
                                    sleep 10; i=$((i + 10))
                                    OUT=$(exe "cat /tmp/pf.txt")
                                    echo "$OUT" | grep -q '^== End' && break
                                done
                                PFR=$DESK/pfsense-$DATE.txt
                                printf '%s\n' "$OUT" > "$PFR"; [ "$DESK" != /root ] && chown "$U" "$PFR" 2>/dev/null
                                echo
                                printf '%s\n' "$OUT" | sed 's/^/   | /'
                                echo
                                x=$(echo "$OUT" | grep 'web logins OK' | grep -oE 'from [0-9a-f.:]+' | awk '{print $2}' | grep -vE '^10\.4\.1\.' | sort -u | tr '\n' ' ')
                                [ -n "$x" ] && prob "pfSense: web logins from addresses outside our LAN: $x"
                                echo "$OUT" | grep -E '^ *user ' | grep -vE '^ *user admin ' | while read -r l; do echo "pfSense: user that is not ours: $l" >> "$W/problems"; done
                                echo "$OUT" | grep -q 'SSH in the configuration *ENABLED' && prob "pfSense: SSH is enabled"
                                echo "$OUT" | grep 'authorized_keys files' | grep -qv 'none' && prob "pfSense: authorized_keys files present"
                                echo "$OUT" | grep 'unusual processes' | grep -q 'see below' && prob "pfSense: unusual processes (see its report)"
                                n=$(echo "$OUT" | awk -F'  +' '/files different from their package/ {print $NF}' | tr -dc '0-9')
                                [ "${n:-0}" -gt 1 ] && prob "pfSense: $n files differ from their package (1 is the known base.txz)"
                                if echo "$OUT" | grep -q '^== End'; then PFOK=yes; res "pfSense check" "done: result above and in $PFR"
                                else res "pfSense check" "INCOMPLETE after 4 minutes: what arrived is in $PFR"; fi
                                ;;
                            *) res "pfSense check" "FAILED: fingerprint on pfSense not as expected (${x:-no answer})" ;;
                        esac
                    fi
                fi
                [ "$PFOK" = yes ] && pf_fixes
                pcurl -o /dev/null "$PF/index.php?logout"
            fi
        fi
        [ "$PFOK" = yes ] || pf_fallback
        rm -f "$J"
    else
        res "pfSense check" "skipped (N)"
    fi
fi

# ---------- 10. state after, comparison
step "state after (read-only)"
UNKNOWN=$(unknown_programs | tr '\n' ' ')
state_full
counters > "$W/after"
echo
echo "== Before and after ($PROFILE)"
awk -F= 'NR==FNR {k=$1; sub(/^[^=]*=/, ""); b[k]=$0; o[++n]=k; next}
         {k=$1; sub(/^[^=]*=/, ""); a[k]=$0}
         END {for (i=1; i<=n; i++) {k=o[i]; printf "   %-36s | %-44s | %s\n", k, b[k], a[k]}}' "$W/before" "$W/after" | tee "$W/table"
echo
echo "== Result of each step"
sed 's/^/   /' "$W/results"
BAD=$(grep -c 'FAILED' "$W/results")
LEFT=
[ "$(files_present)" -eq 0 ] || LEFT="$LEFT; files of the attack in place: $(files_present)"
[ "$(procs | grep -c .)" -eq 0 ] || LEFT="$LEFT; programs running: $(procs | grep -c .)"
[ "$(cnt -E "$KP" /etc/crontab)" -eq 0 ] || LEFT="$LEFT; cron lines: $(cnt -E "$KP" /etc/crontab)"
[ "$(ucron_hits)" -eq 0 ] || LEFT="$LEFT; personal cron lines: $(ucron_hits)"
[ "$(walid_hits)" -eq 0 ] || LEFT="$LEFT; attacker key: $(walid_hits)"
getent passwd aptusr >/dev/null && LEFT="$LEFT; aptusr still there"
getent passwd mother >/dev/null && ! locked mother && LEFT="$LEFT; mother not locked"
case "$PROFILE" in
    welcome|ns1|test|test2) [ -f "$DEF" ] && ! cmp -s /etc/ssh/sshd_config "$DEF" && LEFT="$LEFT; sshd_config of the attacker (not the Debian default)" ;;
esac
echo
if [ -z "$LEFT" ] && [ "$BAD" -eq 0 ]; then
    echo "== $PROFILE: no trace of the attack left (files, programs, cron, key, aptusr, SSH configuration; mother locked)."
else
    BADTXT=; [ "$BAD" -gt 0 ] && BADTXT=" ($BAD failed steps)"
    echo "== $PROFILE: NOT CLEAN YET${LEFT:+:${LEFT#;}}$BADTXT. See above, or run the script again."
fi
echo "   Next check: the next morning after 02:05 (after resizer 01:15 and renicer 01:45 would have run), run the same"
echo "   command again: every step must say 'nothing to do'. Then the other machines: welcome, ns1, test, test-2, SIEM."
echo "   Way back: PVE snapshot pre-disinfection; copies of the changed files in $B; files of the attack in $Q (MANIFEST)."
[ -s "$Q/MANIFEST" ] && echo "   MANIFEST sha256: $(sha256sum "$Q/MANIFEST" | cut -c1-16)..."

step "complete check of $PROFILE AFTER the cleaning (read-only)"
full_check | tee "$W/check"
echo "   Totals after: $(totals "$W/check")   (before: $(totals "$W/check_before"))"
echo
echo "== Complete check: what changed from before to after"
compare_checks "$W/check_before" "$W/check" | tee "$W/check_changes"

# summary for the user (no passwords, no content of the attacker's files)
{
    echo "Disinfection of $PROFILE ($H) on $DATE, run by $OP"
    echo "Seen on 2026-12-02: $P_SEEN"
    echo
    echo "Before and after:"
    cat "$W/table"
    echo
    echo "Result of each step:"
    cat "$W/results"
    echo
    echo "Complete check before: $(totals "$W/check_before"); after: $(totals "$W/check")"
    echo "What changed:"
    cat "$W/check_changes"
    echo
    echo "Complete check after the cleaning (read-only):"
    cat "$W/check"
    echo
    echo "Session log (root only): $LOG"
    echo "Quarantine: $Q ; backups: $B"
    [ -s "$Q/MANIFEST" ] && { echo "MANIFEST (sha256, original path, size and date, place in the quarantine):"; sed '/superfun/s/^[0-9a-f]\{64\}/(sha256 only in the MANIFEST of root)/' "$Q/MANIFEST"; }
} > "$SUMF"
[ "$DESK" != /root ] && chown "$U" "$SUMF" 2>/dev/null
echo "   Summary written: $SUMF"

# ---------- 11. optional: password of the operator (template password, weakness W1)
if [ "$OP" != root ]; then
    echo
    why "the password of $OP is the one of the course template (weakness W1): the teacher knows it. Change it on every machine, then write the new one only in NOTES.md and tell Fabio. passwd does not show what you type and it is not recorded."
    if ask "Change the password of $OP now?"; then
        passwd "$OP" && res "password of $OP" "changed" || res "password of $OP" "NOT changed"
    fi
fi


# ---------- short summary at the end
final_summary() {
    F=$W/final
    {
        echo
        echo "================ SHORT SUMMARY: $PROFILE, $(date '+%F %T') ================"
        if [ -n "$REFT" ]; then
            n=$(grep -c '^reinfection' "$W/problems")
            if [ "$n" -gt 0 ]; then echo "   Reinfection (traces now, logins since the last run of $REFT): YES, $n signs (the steps above cleaned what you answered y to)"
            else echo "   Reinfection (traces now, logins since the last run of $REFT): NO"; fi
        else
            echo "   Reinfection: not checked (this is the first cleaning of this machine)"
        fi
        echo "   Things that are not ours, other problems: $(grep -vc '^reinfection' "$W/problems")"
        echo "   Steps failed or not done: $(grep -cE 'FAILED|NOT DONE|INCOMPLETE' "$W/results")"
        echo "   Complete check after the steps: $(totals "$W/check")"
        if [ -z "$LEFT" ]; then echo "   Traces of the attack now: none"; else echo "   Traces of the attack now:${LEFT#;}"; fi
        if [ -s "$W/problems" ] || grep -qE 'FAILED|NOT DONE|INCOMPLETE' "$W/results" || grep -q '^   FAIL' "$W/check" || [ -n "$LEFT" ]; then
            echo "   What went wrong or is to check:"
            sed 's/^/     - /' "$W/problems"
            grep -E 'FAILED|NOT DONE|INCOMPLETE' "$W/results" | sed 's/  */ /g; s/^/     - step: /'
            grep '^   FAIL' "$W/check" | sed 's/  */ /g; s/^ FAIL/     - check FAIL:/'
            echo "=> SOMETHING TO LOOK AT: the lines above (and the PROBLEM lines in the step 'reinfection')."
        else
            echo "=> ALL GOOD: no reinfection, nothing that is not ours, no step failed."
        fi
        if [ -s "$W/notes" ] || grep -q '^   WARN' "$W/check"; then
            echo "   Notes (not problems):"
            sed 's/^/     - /' "$W/notes"
            grep '^   WARN' "$W/check" | sed 's/  */ /g; s/^ WARN/     - check WARN:/'
        fi
    } > "$F"
    cat "$F"
    cat "$F" >> "$SUMF" 2>/dev/null
}
# ---------- 12. downloaded scripts
DL=$(find /tmp /root /home -maxdepth 3 -type f \( -name 'state_*.sh' -o -name state.sh -o -name incident.sh \) ! -path '/root/evidence*' ! -path '/root/fixes-backup-*' ! -path '/root/quarantine-*' ! -path '*/group4-welcome/*' 2>/dev/null | tr '\n' ' ')
if [ -n "$DL" ]; then
    echo
    echo "   Downloaded scripts on this machine: $DL"
    if ask "Delete them (they stay on GitHub)?"; then rm -f $DL && echo "   Deleted."; fi
fi
final_summary
rm -rf "$W"
echo "== [$(T)] End."
