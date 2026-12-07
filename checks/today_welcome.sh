#!/bin/sh
# welcome only, READ-ONLY: what was done on a day (default today) to the registration form, the login of the mail
# (Dovecot, Postfix), the web server and the accounts, by whom, and why the accounts of the new form do not log in.
# Secrets are masked: passwords, client secrets, tokens and password hashes are never printed.
#   1. who was on the machine: logins (console, desktop, SSH), root shells, every sudo command of the day
#   2. files changed that day in /var/www/welcome, /etc/dovecot, /etc/postfix, /etc/nginx, /etc/php, /etc/group4-mail
#   3. the registration form: how it hashes the password, how it talks to the database, what it calls (OAuth, mail, files)
#   4. the OAuth2 login added to Dovecot (Group 7): its files, the order of the password checks
#   5. why a password is accepted or not: default password scheme, auth errors of the day, accounts created that day
# Usage: sudo sh today_welcome.sh [YYYY-MM-DD]
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/today_welcome.sh && sudo sh today_welcome.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
D=${1:-$(date +%F)}
date -d "$D" >/dev/null 2>&1 || { echo "Not a date: $D"; exit 1; }
N=$(date -d "$D +1 day" +%F)
sec() { printf '\n-- %s\n' "$1"; }
# masking: values after password/secret/token/key, literals in PHP assignments, DSN passwords, password hashes
mask() {
    sed -E 's#(://[^:/@[:space:]]+:)[^@[:space:]]+@#\1********@#g' \
    | sed -E "s/((pass(word|wd)?|secret|token|api_?key)[^=:>]{0,20}(=>|=|:)[[:space:]]*['\"])[^'\"]*/\1********/Ig" \
    | sed -E "s/^([[:space:]]*[A-Za-z_]*(pass(word)?|secret|token|key)[A-Za-z_]*[[:space:]]*=[[:space:]]*)[^[:space:]'\"\$][^[:space:]]*/\1********/I" \
    | sed -E 's/\$(1|2[aby]|5|6|7|y)\$[^[:space:]"'"'"']+/[hash]/g; s/(password=)[^[:space:];"]+/\1********/Ig'
}
show() { cut -c1-170 | mask | sed 's/^/     /'; }

echo "== What was done on $D on $(hostname) - read-only, secrets masked - $(date '+%F %T')"

sec "1. who was on the machine on $D"
echo "   logins (console, desktop, SSH) and root shells:"
journalctl --since "$D" --until "$N" --no-pager -o short-iso 2>/dev/null \
    | grep -E 'session opened for user|Accepted (password|publickey)|New session|su\[|COMMAND=/(usr/)?bin/(ba|da)?sh|COMMAND=/(usr/)?bin/su|sudo -i|sudo -s' \
    | grep -vE 'CRON|cron:session' | sed -E 's/^([0-9-]+)T([0-9:]{8})[^ ]* /\2 /' | show | tail -n 25
echo "   every sudo command of the day (time, account, folder, command):"
journalctl _COMM=sudo --since "$D" --until "$N" --no-pager -o short-iso 2>/dev/null | grep 'COMMAND=' \
    | sed -E 's/^[0-9-]+T([0-9:]{5})[^ ]* [^ ]+ sudo\[[0-9]+\]: *([^ ]+) : .*PWD=([^ ;]+) ; .*COMMAND=/\1  \2  \3  /' | show
echo "   (a root shell, sudo -i or sudo -s, hides the single commands typed inside it: look at the files changed below)"

sec "2. files changed on $D"
for d in /var/www/welcome /etc/dovecot /etc/postfix /etc/nginx /etc/php /etc/group4-mail /etc/systemd/system; do
    [ -d "$d" ] || continue
    find "$d" -xdev -type f -newermt "$D" ! -newermt "$N" 2>/dev/null | while read -r f; do
        printf '     %s  %-60s %8s bytes  %s:%s %s  sha256 %s\n' "$(stat -c '%y' "$f" | cut -c12-19)" "$f" "$(stat -c %s "$f")" \
            "$(stat -c %U "$f")" "$(stat -c %G "$f")" "$(stat -c %a "$f")" "$(sha256sum "$f" | cut -c1-12)"
    done
done | sort
x=$(zcat -f /var/log/apt/history.log* < /dev/null 2>/dev/null | awk -v d="$D" '/^Start-Date:/ {s=($2==d)} s && /^(Commandline|Install|Upgrade|Remove):/' | cut -c1-200)
[ -n "$x" ] && { echo "   packages installed or removed with apt on $D:"; echo "$x" | show; }

sec "3. the registration form (/var/www/welcome/register)"
R=/var/www/welcome/register
if [ -d "$R" ]; then
    ls -la --time-style=+%F_%T "$R" | sed 's/^/     /'
    for f in "$R"/*.php; do
        [ -f "$f" ] || continue
        echo "   $f ($(stat -c '%y' "$f" | cut -c1-19)): lines about passwords, database, external calls"
        grep -nE 'password_hash|password_verify|crypt\(|hash\(|SHA512|BLF|PASSWORD_|\{[A-Z0-9-]+\}|PDO|mysqli|mysql:|INSERT|UPDATE|DELETE|SELECT|mailuser|register\.pw|\.pw|oauth|keycloak|token|client_id|secret|curl|file_get_contents|https?://|header\(|mail\(|exec\(|system\(|shell_exec|passthru|fopen|file_put_contents|\$_(POST|GET|REQUEST)' "$f" | show | head -n 60
    done
else
    echo "   $R not found"
fi

sec "4. the OAuth2 login of Dovecot (Group 7) and the order of the password checks"
for f in /etc/dovecot/dovecot-oauth2.conf.ext /etc/dovecot/conf.d/*oauth2*; do
    [ -f "$f" ] || continue
    echo "   $f ($(stat -c '%y' "$f" | cut -c1-19), $(stat -c %U:%G "$f") $(stat -c %a "$f")):"
    grep -vE '^[[:space:]]*(#|$)' "$f" | show
done
echo "   password checks in the order Dovecot tries them (doveconf -n):"
doveconf -n 2>/dev/null | awk '/^passdb/ {f=1} f {print} f && /^}/ {f=0}' | show
echo "   (an account is accepted by the first check that says yes; a wrong password goes on to the next check)"

sec "5. why a password is accepted or not"
x=$(doveconf -a 2>/dev/null | grep -iE '^[[:space:]]*(passdb_)?default_pass(word)?_scheme' | tr -s ' ' | sort -u | tr '\n' ' ')
echo "   default password scheme (used for rows without a {SCHEME} prefix, like the \$2y\$ of the new form): ${x:-not found in doveconf -a}"
echo "   schemes Dovecot knows: $(doveadm pw -l 2>/dev/null | tr -s ' ' | cut -c1-150)"
echo "   accounts created on $D (format of the password only):"
mariadb -N -B -D mailserver -e "SELECT email, active, created, CASE WHEN password LIKE '{%' THEN SUBSTRING_INDEX(password, '}', 1) WHEN password LIKE '\$2%' THEN 'bcrypt \$2y\$, no {SCHEME} prefix' WHEN password = '!' THEN 'no password' ELSE LEFT(password, 3) END FROM virtual_users WHERE DATE(created) = '$D' ORDER BY created" 2>/dev/null \
    | awk -F'\t' '{printf "     %-32s active %s  created %s  %s\n", $1, $2, $3, $4}'
echo "   authentication messages of Dovecot on $D (newest last):"
journalctl -u dovecot --since "$D" --until "$N" --no-pager -o short-iso 2>/dev/null \
    | grep -iE 'auth|sql\(|oauth|passdb|password|scheme|crypt' | grep -vE 'Login: user=|Logged in' \
    | sed -E 's/^[0-9-]+T([0-9:]{8})[^ ]* [^ ]+ /\1 /' | show | tail -n 30
echo
echo "== Read: section 3 says how the form stores the password; section 5 says which scheme Dovecot uses for it and"
echo "   what the auth errors were. A \$2y\$ hash without a {BLF-CRYPT} or {CRYPT} prefix is checked with the default scheme."
echo "== End."
