#!/bin/sh
# Read-only: evidence and state of the incident found on 2026-12-02 (ice, account mother, backdoor account
# 'aptusr', attacker key in /root/.ssh/authorized_keys, scripts started by /etc/crontab such as /usr/bin/renicer,
# /usr/bin/resizer, /usr/bin/regreat, /etc/ssh/sshd_config replaced) on this VM, and anything else unknown:
# accounts created since 2026-11-01, programs that come from no Debian package, programs started by /etc/crontab.
# It only writes copies into /root/evidence-<date>_<time>-<host>/ (mode 700, root only) and prints a summary.
# It never prints a password, a password hash or the content of a script: the files are copied, not shown.
# Run it on every VM (welcome, ns1, test-2, SIEM):
#   cd /root && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/incident.sh && sha256sum incident.sh && sh incident.sh
# Only the summary, without copying anything:  sh incident.sh --summary
# Manual steps: DOCUMENTATION.md 10.31.
set -u
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
H=$(hostname)

# what we do not know yet, computed once
echo "   looking for accounts and programs we do not know (about 30 seconds)..."
NEWUSERS=$(journalctl --since 2026-11-01 --no-pager 2>/dev/null | grep -oE 'new user: name=[^,]+' | cut -d= -f2 | sort -u)
UNK=$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -type f -newermt 2026-10-23 -print0 2>/dev/null \
      | xargs -0 -r dpkg -S 2>&1 >/dev/null | sed -n 's/.*matching pattern //p' | sort -u)
CRONPROGS=$(grep -vE '^[[:space:]]*(#|$)|^[A-Z_]+=' /etc/crontab | awk '{print $7; print $8}' | grep '^/' | sort -u)

summary() {
    p() { printf '   %-30s %s\n' "$1" "$2"; }
    acc() {
        if getent passwd "$1" >/dev/null; then
            g=$(id -nG "$1" | tr ' ' ',')
            s=$(passwd -S "$1" 2>/dev/null | awk '{print $2}')
            e=$(chage -l "$1" 2>/dev/null | awk -F': ' '/Account expires/ {print $2}')
            case "$s" in L) s="L (locked)";; P) s="P (usable)";; NP) s="NP (no password)";; esac
            p "$1" "uid $(id -u "$1"), shell $(getent passwd "$1" | cut -d: -f7), groups $g; password $s; expires $e"
        else
            p "$1" "absent"
        fi
    }
    echo "== Summary of $H ($(date '+%F %T')), up since $(uptime -s)"
    echo "-- accounts"
    acc mother
    acc aptusr
    p "sudoers lines for them" "$(grep -rlE 'mother|aptusr' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tr '\n' ' ')"
    p "members of the group sudo" "$(getent group sudo | cut -d: -f4)"
    x=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' ')
    p "other accounts with UID 0" "${x:-none}"
    x=$(awk -F: '$3>0 && $3<1000 && $7 ~ /(ba|da|z)?sh$/ {print $1"("$3")"}' /etc/passwd | tr '\n' ' ')
    p "system accounts with a shell" "${x:-none}"
    p "accounts created since 11-01" "$(echo $NEWUSERS)"
    for u in $NEWUSERS; do
        [ "$u" = aptusr ] && continue
        if getent passwd "$u" >/dev/null; then
            p "  $u" "uid $(id -u "$u"), home $(getent passwd "$u" | cut -d: -f6), shell $(getent passwd "$u" | cut -d: -f7), groups $(id -nG "$u" | tr ' ' ','), created $(journalctl --since 2026-11-01 -o short-iso --no-pager | grep -m1 "new user: name=$u," | cut -c1-19)"
        else
            p "  $u" "no longer exists"
        fi
    done
    echo "-- persistence (/etc/crontab)"
    p "lines of ice" "$(grep -c '/usr/local/bin/ice' /etc/crontab)"
    p "lines of /usr/bin/renicer" "$(grep -c '/usr/bin/renicer' /etc/crontab)"
    p "lines of /usr/bin/resizer" "$(grep -c '/usr/bin/resizer' /etc/crontab)"
    o=$(grep -vE '^[[:space:]]*(#|$)|^(SHELL|PATH)=|run-parts|/usr/local/bin/ice|/usr/bin/renicer|/usr/bin/resizer' /etc/crontab | sort | uniq -c | tr -s ' ' | tr '\n' ';')
    p "other lines (count, line)" "${o:-none}"
    p "personal crontabs" "$(ls /var/spool/cron/crontabs/ 2>/dev/null | tr '\n' ' ')"
    x=$(find /etc/cron.d /etc/cron.hourly /etc/cron.daily -type f -newermt '-30 days' 2>/dev/null | tr '\n' ' ')
    p "cron files changed (30 days)" "${x:-none}"
    x=$(find /etc/systemd/system -type f -newermt '-30 days' 2>/dev/null | tr '\n' ' ')
    p "systemd units added (30 days)" "${x:-none}"
    echo "-- programs not from a Debian package (since 2026-10-23) or started by /etc/crontab"
    for f in $(printf '%s\n%s\n' "$UNK" "$CRONPROGS" | grep . | sort -u); do
        [ -f "$f" ] || continue
        p "$f" "$(stat -c '%s bytes, %y' "$f" | cut -d. -f1), $(file -b "$f" | cut -c1-30), sha256 $(sha256sum "$f" | cut -c1-16)..."
    done
    p "/tmp files of ice" "$(cd /tmp && ls -d .isice .isice2 poiuytre poiuytree .test 22_cfg .superfun next.py ice.py 2>/dev/null | tr '\n' ' ')"
    echo "-- SSH and network"
    p "/etc/ssh/sshd_config" "$(stat -c '%s bytes, %y' /etc/ssh/sshd_config | cut -d. -f1)"
    p "drop-ins in sshd_config.d" "$(ls /etc/ssh/sshd_config.d/ 2>/dev/null | tr '\n' ' ')"
    p "effective settings" "$(sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|usepam|denyusers) ' | tr '\n' ';')"
    if [ -s /root/.ssh/authorized_keys ]; then
        p "keys of root" "$(grep -c . /root/.ssh/authorized_keys), comments: $(awk '{print $NF}' /root/.ssh/authorized_keys | tr '\n' ' ')"
    else
        p "keys of root" "none"
    fi
    x=$(find /home /var/www -name 'authorized_keys*' 2>/dev/null | tr '\n' ' ')
    p "other authorized_keys" "${x:-none}"
    p "listening TCP ports" "$(ss -Htlnp | awk '{n=$4; sub(/.*:/,"",n); split($6,a,"\""); print n"/"a[2]}' | sort -t/ -k1,1n -u | tr '\n' ' ')"
    p "network cards (name state MAC)" "$(ip -br link | awk '$1!="lo" {print $1" "$2" "$3}' | tr '\n' ';')"
    p "addresses" "$(ip -4 -br addr | awk '$1!="lo" {print $1" "$3}' | tr '\n' ';')"
    echo "-- activity"
    p "copies of ice running" "$(pgrep -fc '^python3 /usr/local/bin/ice') (started: $(for i in $(pgrep -f '^python3 /usr/local/bin/ice'); do ps -o lstart= -p "$i" | awk '{print $3"/"$2" "$4}'; done | sort | uniq -c | tr -s ' ' | tr '\n' ';'))"
    p "expect processes (poiuytre)" "$(pgrep -c 'poiuytre') (zombies are finished attempts)"
    p "mother: SSH logins today" "$(journalctl -u ssh --since today --no-pager | grep -c 'Accepted password for mother'), from: $(journalctl -u ssh --since today --no-pager | grep 'Accepted password for mother' | grep -oE 'from [0-9.]+' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
    p "mother: refused today" "$(journalctl -u ssh --since today --no-pager | grep -cE 'mother.*(not allowed|expired|Failed password)')"
    p "logins as aptusr or root" "$(journalctl -u ssh --no-pager | grep -cE 'Accepted [a-z-]+ for (aptusr|root) ') (all the journal)"
    p "backdoor commands (sudo)" "$(journalctl _COMM=sudo -o short-iso --no-pager | grep -E 'aptusr|22_cfg|authorized_keys' | sed -n '1p;$p' | cut -c1-19 | tr '\n' ' ') (first and last)"
}

if [ "${1:-}" = --summary ]; then
    summary
    exit 0
fi

D=/root/evidence-$(date +%F_%H%M)-$H
umask 077
mkdir -p "$D/tmp" "$D/programs" && chmod 700 "$D" || exit 1
echo "== Evidence of $H in $D (root only)"
for f in /etc/crontab /etc/ssh/sshd_config /etc/passwd /etc/group; do
    [ -e "$f" ] && cp -a "$f" "$D/$(echo "${f#/}" | tr / _)"
done
# every program we do not know and every program started by /etc/crontab (ice, renicer, resizer, regreat...)
for f in $(printf '%s\n%s\n' "$UNK" "$CRONPROGS" | grep . | sort -u); do
    [ -f "$f" ] && cp -a "$f" "$D/programs/$(echo "${f#/}" | tr / _)"
done
[ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "$D/etc_ssh_sshd_config.d"
[ -d /root/.ssh ] && cp -a /root/.ssh "$D/root_.ssh"
for f in .isice .isice2 poiuytre poiuytree ice.py ice2.py next.py 22_cfg .superfun .test; do
    [ -e "/tmp/$f" ] && cp -a "/tmp/$f" "$D/tmp/"
done
ls -la --time-style=full-iso /tmp > "$D/tmp-listing.txt"
ls -la --time-style=full-iso /etc/cron.d /var/spool/cron/crontabs /root/.ssh > "$D/cron-and-ssh-listing.txt" 2>&1
{
    for u in mother aptusr $NEWUSERS; do
        getent passwd "$u" || continue
        id "$u"
        grep "^$u:" /etc/shadow | cut -d: -f1,3-
        h=$(getent passwd "$u" | cut -d: -f6)
        [ -d "$h" ] && ls -la --time-style=full-iso "$h"
        echo
    done
    journalctl --since 2026-11-01 -o short-iso --no-pager | grep -E 'new user: name=|new group: name=|useradd|usermod|userdel'
} > "$D/accounts.txt" 2>&1
grep -rnE 'mother|aptusr' /etc/sudoers /etc/sudoers.d/ > "$D/sudoers-lines.txt" 2>&1
{ ip -br link; ip -br addr; ip route; } > "$D/network.txt"
ps -eo pid,ppid,user,lstart,etime,args --forest > "$D/processes.txt"
ss -tunap > "$D/sockets.txt"
uptime -s > "$D/uptime.txt"
journalctl _COMM=sudo -o short-iso --no-pager > "$D/sudo-all.txt"
journalctl -u ssh -o short-iso --no-pager > "$D/ssh-all.txt"
echo "   saving the whole journal (can take a minute)..."
journalctl -o short-iso --no-pager | gzip > "$D/journal-all.txt.gz"
summary > "$D/summary.txt"
(cd "$D" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS)
echo "   $(grep -c . "$D/SHA256SUMS") files, fingerprints in $D/SHA256SUMS; programs copied: $(ls "$D/programs" | tr '\n' ' ')"
echo
cat "$D/summary.txt"
