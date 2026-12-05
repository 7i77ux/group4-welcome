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
# each step also go into a summary on the Desktop of the user who ran sudo (or in his home folder).
# Run it again later (the next morning after 02:05): every step must say "nothing to do".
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
prl() { x=$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin" {print $2}'); echo "${x:-?}"; }
unknown_programs() {
    find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -type f -newermt 2026-10-23 -print0 2>/dev/null \
        | xargs -0 -r dpkg -S 2>&1 >/dev/null | sed -n 's/.*matching pattern //p' | sort -u \
        | grep -vxF "$(printf '%s\n' $KF)"
}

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
    case "$u" in sender|receiver) note=" (test user of the mail, created 11-10 before the infection, without sudo: probably ours, ask Fabio)" ;; esac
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
if [ "$(prl)" = no ]; then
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
    if run "sshd -t"; then
        UNIT=ssh; systemctl cat ssh.service >/dev/null 2>&1 || UNIT=sshd
        run "systemctl restart $UNIT"
        sleep 1
        if systemctl is-active --quiet "$UNIT" || systemctl is-active --quiet ssh.socket; then res "SSH restarted" "done: $(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|usepam) ' | tr '\n' ' ')"
        else res "SSH restarted" "FAILED: $UNIT not active (use the console; backup in $B)"; fi
        [ -f "$DROPIN" ] && { [ "$(prl)" = no ] && res "root over SSH" "refused (permitrootlogin no)" || res "root over SSH" "FAILED: still $(prl)"; }
    else
        echo "   The new configuration is not valid: putting back the previous one, SSH not restarted."
        [ -f "$B/sshd_config" ] && cp -a "$B/sshd_config" /etc/ssh/sshd_config
        rm -f "$DROPIN"
        res "SSH configuration" "FAILED: sshd -t not OK, previous files put back"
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

# ---------- 12. downloaded scripts
DL=$(find /tmp /root /home -maxdepth 3 -type f \( -name 'state_*.sh' -o -name state.sh -o -name incident.sh \) ! -path '/root/evidence*' ! -path '/root/fixes-backup-*' ! -path '/root/quarantine-*' ! -path '*/group4-welcome/*' 2>/dev/null | tr '\n' ' ')
rm -rf "$W"
if [ -n "$DL" ]; then
    echo
    echo "   Downloaded scripts on this machine: $DL"
    if ask "Delete them (they stay on GitHub)?"; then rm -f $DL && echo "   Deleted."; fi
fi
echo "== [$(T)] End."
