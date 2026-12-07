#!/bin/sh
# welcome only. Accounts of the new registration form do not log in (found on 2026-12-07).
# Cause: since 2026-12-07 15:43 the form stores password_hash(..., PASSWORD_DEFAULT), i.e. "$2y$12$..." WITHOUT a
# scheme prefix, and Dovecot checks a password without prefix with its default scheme, PLAIN: the typed password is
# compared with the text "$2y$12$..." and never matches. Then the OAuth2 check of Group 7 fails too, and the client
# gets "temporary failure".
# Fix, one step at a time [y/N], with a backup first and a check after:
#   1. database: "{BLF-CRYPT}" is put in front of every "$2y$"/"$2b$" hash that has no prefix (the registered
#      passwords become valid at once; nothing else changes)
#   2. form: the new accounts are stored as '{BLF-CRYPT}' . password_hash($password, PASSWORD_BCRYPT)
#   3. optional: doveadm auth test of one account (you type its password; it is not shown)
#   4. the OAuth2 file with the client secret of Group 7: readable only by root and dovecot
# Passwords, secrets and hashes are never printed.
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/fixes/fix_bcrypt.sh && sudo sh fix_bcrypt.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
db() { mariadb -N -B -D mailserver -e "$1"; }
DATE=$(date +%F_%H%M%S); B=/root/fixes-backup-$DATE-bcrypt
F=/var/www/welcome/register/index.php
OX=/etc/dovecot/dovecot-oauth2.conf.ext
echo "== Accounts of the new form that do not log in - $(hostname) - $(date '+%F %T')"
if [ "$(hostname)" != welcome ] && ! ip -4 -o addr show 2>/dev/null | grep -q ' 10\.4\.2\.11/'; then
    ask "This does not look like welcome. Go on anyway?" || { echo "   Stopped: nothing changed."; exit 1; }
fi
db "SELECT 1" >/dev/null 2>&1 || { echo "   MariaDB does not answer to root (sudo mariadb): stopped, nothing changed."; exit 1; }
mkdir -p "$B" && chmod 700 "$B" || exit 1
echo "   default password scheme of Dovecot: $(doveconf -a 2>/dev/null | grep -iE '^[[:space:]]*(passdb_)?default_pass(word)?_scheme' | tr -s ' ' | sort -u | tr '\n' ' ')"
case " $(doveadm pw -l 2>/dev/null) " in *" BLF-CRYPT "*) echo "   bcrypt (BLF-CRYPT) supported by Dovecot: yes" ;; *) echo "   BLF-CRYPT not supported by this Dovecot: stopped, nothing changed."; exit 1 ;; esac

# 1. database
echo
echo "-- 1. database: bcrypt hashes without a scheme prefix"
LIST=$(db "SELECT email FROM virtual_users WHERE password LIKE '\$2y\$%' OR password LIKE '\$2b\$%' ORDER BY email")
if [ -z "$LIST" ]; then
    echo "   RESULT: nothing to do (every hash has its prefix)"
else
    echo "$LIST" | sed 's/^/     /'
    echo "   Why: without a prefix Dovecot checks these passwords as PLAIN text and refuses every login."
    echo "   Command: UPDATE virtual_users SET password = CONCAT('{BLF-CRYPT}', password) WHERE password LIKE '\$2y\$%' OR password LIKE '\$2b\$%'"
    if ask "Add the {BLF-CRYPT} prefix to these $(echo "$LIST" | grep -c .) accounts?"; then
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

# 2. form
echo
echo "-- 2. the registration form: $F"
if [ ! -f "$F" ]; then
    echo "   RESULT: $F not found, skipped"
elif grep -q "'{BLF-CRYPT}' *\. *password_hash" "$F"; then
    echo "   RESULT: nothing to do (the form already stores the {BLF-CRYPT} prefix)"
elif grep -qE '\$storedPassword *= *password_hash\(\$password, *PASSWORD_[A-Z]+\);' "$F"; then
    grep -nE '\$storedPassword *= *password_hash' "$F" | sed 's/^/     now:  /'
    echo "   Why: the next registrations would have the same problem."
    echo "   New line: \$storedPassword = '{BLF-CRYPT}' . password_hash(\$password, PASSWORD_BCRYPT);"
    echo "   (PASSWORD_BCRYPT so that the format stays bcrypt even if a new PHP changes its default)"
    if ask "Change this line of the form (copy first in $B)?"; then
        cp -a "$F" "$B/index.php"
        sed -i -E "s/\\\$storedPassword *= *password_hash\(\\\$password, *PASSWORD_[A-Z]+\);/\$storedPassword = '{BLF-CRYPT}' . password_hash(\$password, PASSWORD_BCRYPT);/" "$F"
        grep -nE '\$storedPassword *=.*password_hash' "$F" | sed 's/^/     after: /'
        ok=yes
        if command -v php >/dev/null 2>&1; then php -l "$F" >/dev/null 2>&1 || ok=no; fi
        c=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' --resolve welcome.group4.umons:443:127.0.0.1 https://welcome.group4.umons/register/)
        case "$c" in 200|30[0-9]) ;; *) ok=no ;; esac
        if [ "$ok" = yes ]; then echo "   RESULT: done (PHP syntax OK where php exists, /register/ answers $c)"
        else cp -a "$B/index.php" "$F"; echo "   RESULT: FAILED (/register/ answered ${c:-nothing}): the form was put back as it was"; fi
    else
        echo "   RESULT: skipped (N)"
    fi
else
    echo "   RESULT: the line \$storedPassword = password_hash(...) was not found: change it by hand (see the header)"
fi

# 3. test
echo
echo "-- 3. test one account (optional)"
if ask "Test the login of one account now (you type the address and its password, not shown)?"; then
    printf '   >> address: '; read -r e || e=
    [ -n "$e" ] && doveadm auth test "$e" 2>&1 | grep -E 'auth succeeded|auth failed|internal|Error' | sed 's/^/     /'
    echo "   expected: passdb: <address> auth succeeded"
fi

# 4. OAuth2 file with the client secret
echo
echo "-- 4. OAuth2 file of Group 7 (it holds the client secret)"
if [ -f "$OX" ]; then
    echo "   now: $(stat -c '%U:%G %a' "$OX") $OX; debug: $(grep -E '^[[:space:]]*debug' "$OX" | tr -s ' ' | head -n 1)"
    if [ "$(stat -c %a "$OX")" != 640 ] || [ "$(stat -c %G "$OX")" != dovecot ]; then
        echo "   Why: the file holds the client secret of Group 7; only root and Dovecot must read it (like 99-group7-oauth2.conf)."
        if ask "Set it to root:dovecot 640?"; then chown root:dovecot "$OX" && chmod 640 "$OX" && echo "   RESULT: done ($(stat -c '%U:%G %a' "$OX"))"; else echo "   RESULT: skipped (N)"; fi
    else
        echo "   RESULT: nothing to do (root:dovecot 640)"
    fi
    echo "   Note for Fabio: 'debug = yes' can write the details of every OAuth2 request in the log; set it to no when the tests are over."
else
    echo "   $OX not found"
fi
echo
echo "== End. Backups in $B. For the change log: $(date +%F), bcrypt hashes of the form prefixed with {BLF-CRYPT}; form fixed."
