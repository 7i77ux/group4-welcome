#!/bin/sh
# welcome only. Accounts of the mail service (MariaDB mailserver.virtual_users) and their standard folders.
#   1. lists the accounts: active, waiting for approval (registered through /register, active = 0), disabled (no password)
#   2. offers to approve each registration that is waiting, one at a time [y/N] (active = 1); the previous state is
#      saved first in /root/fixes-backup-<date>-mail/
#   3. checks Drafts, Sent, Trash, Junk in every active mailbox and creates only the missing ones [y/N]
#      (doveadm mailbox create -s: created and subscribed; the same folders Dovecot creates at the first login,
#      /etc/dovecot/conf.d/99-group4-mailboxes.conf, 2026-11-25)
#   4. checks again and prints a short summary
# Passwords and their hashes are never printed.
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/fixes/mail_folders.sh && sudo sh mail_folders.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
FOLDERS="Drafts Sent Trash Junk"
DATE=$(date +%F_%H%M%S)
B=/root/fixes-backup-$DATE-mail
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
db() { mariadb -N -B -D mailserver -e "$1"; }

echo "== Mail accounts and folders - $(hostname) - $(date '+%F %T')"
if [ "$(hostname)" != welcome ] && ! ip -4 -o addr show 2>/dev/null | grep -q ' 10\.4\.2\.11/'; then
    ask "This does not look like welcome. Go on anyway?" || { echo "   Stopped: nothing changed."; exit 1; }
fi
command -v doveadm >/dev/null 2>&1 || { echo "   doveadm not found: is this the mail server?"; exit 1; }
if ! db "SELECT 1" >/dev/null 2>&1; then
    echo "   MariaDB does not answer to root (sudo mariadb): stopped, nothing changed."; exit 1
fi

# 1. accounts (the hash is only classified, never printed)
A=$(db "SELECT email, active, CASE WHEN password IS NULL OR password = '' OR password = '!' THEN 'nopw' ELSE 'pw' END FROM virtual_users ORDER BY email")
echo
echo "-- 1. accounts of the mail service"
echo "$A" | awk -F'\t' '{s = ($2 == 1) ? "active" : (($3 == "pw") ? "WAITING for approval" : "disabled (no password)"); printf "     %-38s %s\n", $1, s}'
NA=$(echo "$A" | awk -F'\t' '$2 == 1' | grep -c .); NW=$(echo "$A" | awk -F'\t' '$2 != 1 && $3 == "pw"' | grep -c .)
echo "     active: $NA; waiting for approval: $NW"

# 2. registrations waiting for approval
APPROVED=
if [ "$NW" -gt 0 ]; then
    echo
    echo "-- 2. registrations waiting for approval"
    echo "   Why: the form /register creates accounts with active = 0; only an administrator activates them. Approve only"
    echo "   addresses you recognise (a customer who asked, another group, the teacher). Command for each one:"
    echo "     mariadb -D mailserver -e \"UPDATE virtual_users SET active = 1 WHERE email = '<address>'\""
    mkdir -p "$B" && chmod 700 "$B"
    db "SELECT email, active FROM virtual_users ORDER BY email" > "$B/virtual_users-active-before.txt"
    echo "   State before saved in $B/virtual_users-active-before.txt (addresses and active only)"
    for e in $(echo "$A" | awk -F'\t' '$2 != 1 && $3 == "pw" {print $1}'); do
        if ask "Approve $e?"; then
            db "UPDATE virtual_users SET active = 1 WHERE email = '$e' AND active = 0"
            if [ "$(db "SELECT active FROM virtual_users WHERE email = '$e'")" = 1 ]; then echo "     approved: $e"; APPROVED="$APPROVED $e"
            else echo "     FAILED: $e is still not active"; fi
        else
            echo "     left waiting: $e"
        fi
    done
fi

# 3. folders of every active account
echo
echo "-- 3. standard folders ($FOLDERS) of the active accounts"
ACT=$(db "SELECT email FROM virtual_users WHERE active = 1 ORDER BY email")
: > /tmp/.mf.$$
for e in $ACT; do
    have=$(doveadm mailbox list -u "$e" 2>/dev/null)
    miss=; for f in $FOLDERS; do echo "$have" | grep -qx "$f" || miss="$miss $f"; done
    if [ -n "$miss" ]; then printf '     %-38s missing:%s\n' "$e" "$miss"; echo "$e$miss" >> /tmp/.mf.$$
    else printf '     %-38s all present\n' "$e"; fi
done
NM=$(grep -c . /tmp/.mf.$$)
if [ "$NM" -gt 0 ]; then
    echo "   Why: Dovecot creates these folders at the first login; creating them now makes them ready for accounts that"
    echo "   never logged in, and Thunderbird finds Sent and Drafts on the server. Command for each account:"
    echo "     doveadm mailbox create -s -u <address> <missing folders>"
    if ask "Create the missing folders in $NM mailboxes?"; then
        while read -r e miss; do
            doveadm mailbox create -s -u "$e" $miss < /dev/null 2>&1 | grep -v 'already exists' | sed 's/^/     /'
        done < /tmp/.mf.$$
    else
        echo "     skipped (N)"
    fi
else
    echo "   nothing to do"
fi
rm -f /tmp/.mf.$$

# 4. check again
echo
echo "-- 4. check"
BAD=0
for e in $(db "SELECT email FROM virtual_users WHERE active = 1 ORDER BY email"); do
    have=$(doveadm mailbox list -u "$e" 2>/dev/null)
    miss=; for f in $FOLDERS; do echo "$have" | grep -qx "$f" || miss="$miss $f"; done
    if [ -z "$miss" ]; then printf '     OK   %-38s INBOX %s\n' "$e" "$FOLDERS"
    else printf '     MISS %-38s%s\n' "$e" "$miss"; BAD=$((BAD + 1)); fi
done
echo
echo "== Summary: $(db "SELECT COUNT(*) FROM virtual_users WHERE active = 1") active accounts, approved now:${APPROVED:- none}; accounts with missing folders: $BAD"
[ -n "$APPROVED" ] && echo "   For the change log: $(date +%F), approved through fixes/mail_folders.sh:$APPROVED"
echo "== End."
