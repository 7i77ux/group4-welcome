#!/bin/sh
# welcome only. Sections 1-5 READ-ONLY: what was done on a day (default today) to the registration form, the login of
# the mail (Dovecot, Postfix), the web server and the accounts, by whom, and why the accounts of the new form do not log in.
# Section 6 FIXES that: it asks [y/N] before each change, backs up first, checks after.
# Secrets are masked: passwords, client secrets, tokens and password hashes are never printed.
#   1. who was on the machine: logins (console, desktop, SSH), root shells, every sudo command of the day
#   2. files changed that day in /var/www/welcome, /etc/dovecot, /etc/postfix, /etc/nginx, /etc/php, /etc/group4-mail
#   3. the registration form: how it hashes the password, how it talks to the database, what it calls (OAuth, mail, files)
#   4. the OAuth2 login added to Dovecot (Group 7): its files, the order of the password checks
#   5. why a password is accepted or not: default password scheme, auth errors of the day, accounts created that day
#   6. fix, each step [y/N]: {BLF-CRYPT} in front of the bcrypt hashes without prefix (database), the form back to
#      {SHA512-CRYPT} like the original one, optional login test of one account, OAuth2 file of Group 7 root:dovecot 640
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

sec "6. fix: bcrypt hashes without a scheme prefix (asks before each change; Enter = no)"
echo "   Why: since 2026-12-07 the form stores password_hash() = \$2y\$... with no prefix; Dovecot checks it as PLAIN"
echo "   (default scheme), compares the typed password with the text \$2y\$... and refuses; then the OAuth2 check of"
echo "   Group 7 fails too and the client gets 'temporary failure'."
echo "   6.1: the hashes already saved are bcrypt (\$2y\$): without the password they cannot become SHA512, so they get"
echo "   the label of their real format, {BLF-CRYPT}. 6.2: new registrations go back to {SHA512-CRYPT}, like the original form."
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
db() { mariadb -N -B -D mailserver -e "$1"; }
B=/root/fixes-backup-$(date +%F_%H%M%S)-bcrypt
bk() { mkdir -p "$B" && chmod 700 "$B"; }
F=$R/index.php
OX=/etc/dovecot/dovecot-oauth2.conf.ext
go=yes
if [ "$(hostname)" != welcome ] && ! ip -4 -o addr show 2>/dev/null | grep -q ' 10\.4\.2\.11/'; then
    ask "This does not look like welcome. Go on with the fix anyway?" || go=no
fi
case " $(doveadm pw -l 2>/dev/null) " in *" BLF-CRYPT "*) ;; *) echo "   BLF-CRYPT not supported by this Dovecot"; go=no ;; esac
if [ "$go" = no ]; then
    echo "   RESULT: section 6 skipped, nothing changed"
else
    echo "   6.1 database"
    if ! db "SELECT 1" >/dev/null 2>&1; then
        echo "   RESULT: MariaDB does not answer to root (sudo mariadb): skipped"
    else
        LIST=$(db "SELECT email FROM virtual_users WHERE password LIKE '\$2y\$%' OR password LIKE '\$2b\$%' ORDER BY email")
        if [ -z "$LIST" ]; then
            echo "   RESULT: nothing to do (every hash has its prefix)"
        else
            echo "$LIST" | sed 's/^/     /'
            echo "   Command: UPDATE virtual_users SET password = CONCAT('{BLF-CRYPT}', password) WHERE password LIKE '\$2y\$%' OR password LIKE '\$2b\$%'"
            if ask "Add the {BLF-CRYPT} prefix to these $(echo "$LIST" | grep -c .) accounts?"; then
                bk || exit 1
                ( umask 077; db "SELECT email, password FROM virtual_users" > "$B/virtual_users-email-password.tsv" )
                echo "   backup of the table (email and hash, root only): $B/virtual_users-email-password.tsv"
                db "UPDATE virtual_users SET password = CONCAT('{BLF-CRYPT}', password) WHERE password LIKE '\$2y\$%' OR password LIKE '\$2b\$%'"
                n=$(db "SELECT COUNT(*) FROM virtual_users WHERE password LIKE '{BLF-CRYPT}\$2%'"); m=$(db "SELECT COUNT(*) FROM virtual_users WHERE password LIKE '\$2%'")
                echo "   RESULT: $n accounts with {BLF-CRYPT}, $m left without prefix"
                echo "   way back: mariadb -D mailserver -e \"UPDATE virtual_users SET password = SUBSTRING(password, 12) WHERE password LIKE '{BLF-CRYPT}%'\""
            else
                echo "   RESULT: skipped (N)"
            fi
        fi
    fi

    echo "   6.2 the registration form: $F"
    PAT='\$storedPassword *= *(.\{BLF-CRYPT\}. *\. *)?password_hash\(\$password, *PASSWORD_[A-Z]+\);'
    NEWL=$(cat <<'EOF'
$storedPassword = '{SHA512-CRYPT}' . crypt($password, '$6$rounds=50000$' . bin2hex(random_bytes(8)) . '$');
EOF
)
    if [ ! -f "$F" ]; then
        echo "   RESULT: $F not found, skipped"
    elif grep -q "'{SHA512-CRYPT}' *\. *crypt(" "$F"; then
        echo "   RESULT: nothing to do (the form already stores {SHA512-CRYPT}, the format of the original form)"
    elif grep -qE "$PAT" "$F"; then
        grep -nE '\$storedPassword *=.*password_hash' "$F" | sed 's/^/     now:  /'
        echo "   Why: the original form (2026-11-24, NOTES 8) stored {SHA512-CRYPT}\$6\$rounds=50000\$<16 hex>, like every other"
        echo "   account; the version of 2026-12-07 changed it to bcrypt without prefix. Back to the original format:"
        echo "   New line: $NEWL"
        if ask "Change this line of the form (copy first in $B)?"; then
            bk || exit 1
            cp -a "$F" "$B/index.php"
            sed -i -E "s/$PAT/$NEWL/" "$F"
            grep -nE "'\{SHA512-CRYPT\}' *\. *crypt\(" "$F" | sed 's/^/     after: /'
            ok=yes; why=
            grep -q "'{SHA512-CRYPT}' *\. *crypt(" "$F" || { ok=no; why="$why line not changed;"; }
            if command -v php >/dev/null 2>&1; then
                php -l "$F" >/dev/null 2>&1 || { ok=no; why="$why PHP syntax error;"; }
                h=$(php -r "\$password = 'Test-1234'; $NEWL echo \$storedPassword;" 2>/dev/null)
                case "$h" in '{SHA512-CRYPT}$6$rounds=50000$'*) ;; *) ok=no; why="$why the new line does not give {SHA512-CRYPT}\$6\$rounds=50000\$;" ;; esac
                [ "$ok" = yes ] && { doveadm pw -t "$h" -p 'Test-1234' 2>&1 | grep -q verified || { ok=no; why="$why Dovecot does not verify the test hash;"; }; }
            fi
            c=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/register/)
            case "$c" in 200|30[0-9]) ;; *) ok=no; why="$why /register/ answered ${c:-nothing};" ;; esac
            if [ "$ok" = yes ]; then echo "   RESULT: done (PHP syntax OK, a test hash made by the new line verified by Dovecot, /register/ answers $c)"
            else cp -a "$B/index.php" "$F"; echo "   RESULT: FAILED ($why ): the form was put back as it was"; fi
        else
            echo "   RESULT: skipped (N)"
        fi
    else
        echo "   RESULT: the line \$storedPassword = password_hash(...) was not found: change it by hand to"
        echo "     $NEWL"
    fi

    echo "   6.3 test one account (optional)"
    if ask "Test the login of one account now (you type the address and its password, not shown)?"; then
        printf '   >> address: '; read -r e || e=
        [ -n "$e" ] && doveadm auth test "$e" 2>&1 | grep -E 'auth succeeded|auth failed|internal|Error' | sed 's/^/     /'
        echo "   expected: passdb: <address> auth succeeded"
    fi

    echo "   6.4 OAuth2 file of Group 7 (it holds the client secret)"
    if [ -f "$OX" ]; then
        echo "   now: $(stat -c '%U:%G %a' "$OX") $OX; debug: $(grep -E '^[[:space:]]*debug' "$OX" | tr -s ' ' | head -n 1)"
        if [ "$(stat -c %a "$OX")" != 640 ] || [ "$(stat -c %G "$OX")" != dovecot ]; then
            echo "   Why: only root and Dovecot must read the client secret (like 99-group7-oauth2.conf)."
            if ask "Set it to root:dovecot 640?"; then chown root:dovecot "$OX" && chmod 640 "$OX" && echo "   RESULT: done ($(stat -c '%U:%G %a' "$OX"))"; else echo "   RESULT: skipped (N)"; fi
        else
            echo "   RESULT: nothing to do (root:dovecot 640)"
        fi
        echo "   Note for Fabio: 'debug = yes' can write the details of every OAuth2 request in the log; set it to no when the tests are over."
    else
        echo "   $OX not found"
    fi
    [ -d "$B" ] && echo "   backups of this run: $B"
fi
echo
echo "== Read: section 3 says how the form stores the password; section 5 says which scheme Dovecot uses for it and"
echo "   what the auth errors were. A \$2y\$ hash without a {BLF-CRYPT} or {CRYPT} prefix is checked with the default scheme."
echo "   Section 6 says what was changed (RESULT lines); run the script again: 6.1 and 6.2 must say 'nothing to do'."
echo "== End."
