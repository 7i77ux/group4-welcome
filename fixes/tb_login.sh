#!/bin/sh
# Thunderbird on a VM: an account that does not log in ("Temporary authentication failure", the copy is not put in Sent)
# while 'doveadm auth test' with the same password succeeds: Thunderbird sends another password (the one saved at the
# first attempt) or uses a wrong server. Run it as the desktop user, WITHOUT sudo (the Thunderbird profile is the user's).
#   1. read-only: every account of Thunderbird, its IMAP server and the SMTP server it sends with; what is wrong is marked
#   2. optional: test an address and its password (typed, not shown) on IMAP 993 and SMTP 587, the path Thunderbird uses
#   3. [y/N], Thunderbird closed, backup first: delete the passwords saved for the *.group4.umons servers, so that
#      Thunderbird asks them again (for every account on those servers, because the saved user names are encrypted)
# Passwords are never printed or saved by this script.
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/fixes/tb_login.sh && sh tb_login.sh
LC_ALL=C; export LC_ALL
[ "$(id -u)" = 0 ] && { echo "Run it as the desktop user, without sudo: sh $0 (the Thunderbird profile belongs to that user)"; exit 1; }
H=${MAILHOST:-mail.group4.umons}
ask() { printf '   >> %s [y/N] ' "$1"; read -r a || a=; case "$a" in y|Y|yes|s|S|si) return 0 ;; esac; return 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 not found: do it from Thunderbird (Settings > Privacy & Security > Saved Passwords)"; exit 1; }
PROFILES=$(for f in "$HOME"/.thunderbird/*/prefs.js "$HOME"/snap/thunderbird/common/.thunderbird/*/prefs.js; do [ -f "$f" ] && dirname "$f"; done)
echo "== Thunderbird logins - $(hostname) - $(id -un) - $(date '+%F %T')"
[ -n "$PROFILES" ] || { echo "   no Thunderbird profile found in $HOME/.thunderbird: nothing to do"; exit 1; }

echo
echo "-- 1. accounts of Thunderbird and their servers (expected: $H, IMAP 993 SSL/TLS, SMTP 587 STARTTLS,"
echo "      authentication 'Normal password', user name = the full address, SMTP user = the same address)"
for P in $PROFILES; do
    echo "   profile $P"
    python3 -I - "$P/prefs.js" "$H" <<'EOF'
import re, sys
p = {}
for l in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r'user_pref\("([^"]+)",\s*(.*)\);\s*$', l.strip())
    if m:
        v = m.group(2).strip()
        p[m.group(1)] = v[1:-1] if v.startswith('"') else v
H = sys.argv[2]
sec = {"0": "none", "1": "STARTTLS if possible", "2": "STARTTLS", "3": "SSL/TLS"}
auth = {"1": "none", "2": "old method", "3": "Normal password", "4": "Encrypted password", "5": "Kerberos", "6": "NTLM", "10": "OAuth2"}
def smtp(k, f, d=""):
    for pre in ("mail.smtpserver.", "mail.outgoingserver."):
        if pre + k + "." + f in p: return p[pre + k + "." + f]
    return d
for acc in [a.strip() for a in p.get("mail.accountmanager.accounts", "").split(",") if a.strip()]:
    s = p.get("mail.account.%s.server" % acc, ""); g = lambda f, d="": p.get("mail.server.%s.%s" % (s, f), d)
    if g("type") not in ("imap", "pop3"): continue
    ids = [i for i in p.get("mail.account.%s.identities" % acc, "").split(",") if i]
    mail = p.get("mail.identity.%s.useremail" % ids[0], "") if ids else ""
    st = g("socketType", "0"); port = g("port", "993" if st == "3" else "143"); am = g("authMethod", "3")
    bad = []
    if g("hostname") != H: bad.append("server is not " + H)
    if st != "3" or port != "993": bad.append("IMAP must be 993 SSL/TLS")
    if am != "3": bad.append("authentication must be Normal password")
    if g("userName") != mail: bad.append("user name is not the full address")
    print("     %-28s IMAP %s:%s %s, %s, user %s%s" % (mail or "(no address)", g("hostname"), port, sec.get(st, st), auth.get(am, am), g("userName"), "   <-- " + "; ".join(bad) if bad else "   OK"))
    k = ""
    if ids:
        k = p.get("mail.identity.%s.smtpServer" % ids[0], "") or p.get("mail.identity.%s.outgoingServer" % ids[0], "")
    k = k or p.get("mail.smtp.defaultserver", "") or p.get("mail.outgoingserver.defaultserver", "")
    if not k:
        print("     %-28s SMTP not set   <-- choose %s 587 STARTTLS" % ("", H)); continue
    sst = smtp(k, "try_ssl", "0"); sport = smtp(k, "port", "587"); sam = smtp(k, "authMethod", "3"); su = smtp(k, "username")
    bad = []
    if smtp(k, "hostname") != H: bad.append("server is not " + H)
    if sst != "2" or sport != "587": bad.append("SMTP must be 587 STARTTLS")
    if sam != "3": bad.append("authentication must be Normal password")
    if su != mail: bad.append("sends with the login of " + (su or "nobody") + ", not of " + mail)
    print("     %-28s SMTP %s:%s %s, %s, user %s%s" % ("", smtp(k, "hostname"), sport, sec.get(sst, sst), auth.get(sam, sam), su, "   <-- " + "; ".join(bad) if bad else "   OK"))
EOF
    if [ -f "$P/logins.json" ]; then
        echo "     saved passwords (server and how many; user names and passwords are encrypted, not shown):"
        python3 -I - "$P/logins.json" <<'EOF'
import json, sys, collections
c = collections.Counter(l.get("hostname", "?") for l in json.load(open(sys.argv[1])).get("logins", []))
for h, n in sorted(c.items()): print("       %-45s %d" % (h, n))
if not c: print("       none")
EOF
    fi
done

echo
echo "-- 2. test an address and its password on $H (optional; the password is not shown nor saved)"
if ask "Test one address now?"; then
    printf '   >> address: '; read -r U || U=
    printf '   >> password (not shown): '; trap 'stty echo 2>/dev/null' EXIT INT TERM; stty -echo 2>/dev/null; read -r PW || PW=; stty echo 2>/dev/null; echo
    if [ -n "$U" ] && [ -n "$PW" ]; then
        B=$(printf '\0%s\0%s' "$U" "$PW" | base64 | tr -d '\n'); PW=
        r=$({ sleep 2; printf 'a1 AUTHENTICATE PLAIN %s\r\n' "$B"; sleep 3; printf 'a2 LOGOUT\r\n'; sleep 1; } \
            | timeout 20 openssl s_client -quiet -connect "$H:993" -servername "$H" 2>/dev/null | tr -d '\r' | grep -m1 '^a1 ')
        case "$r" in "a1 OK"*) echo "   IMAP 993: OK, password accepted" ;; "") echo "   IMAP 993: no answer from $H:993" ;; *) echo "   IMAP 993: REFUSED ($r)" ;; esac
        r=$({ sleep 2; printf 'EHLO tb-login.group4.umons\r\n'; sleep 2; printf 'AUTH PLAIN %s\r\n' "$B"; sleep 3; printf 'QUIT\r\n'; sleep 1; } \
            | timeout 25 openssl s_client -quiet -starttls smtp -connect "$H:587" -servername "$H" 2>/dev/null | tr -d '\r' | grep -m1 -E '^(235|4[0-9][0-9]|5[0-9][0-9])[ -]')
        case "$r" in 235*) echo "   SMTP 587: OK, password accepted" ;; "") echo "   SMTP 587: no answer from $H:587" ;; *) echo "   SMTP 587: REFUSED ($r)" ;; esac
        B=
        echo "   If both are OK, this password is right: type exactly it when Thunderbird asks (step 3)."
    fi
fi

echo
echo "-- 3. make Thunderbird ask the passwords again"
for P in $PROFILES; do
    L=$P/logins.json
    [ -f "$L" ] || { echo "   $P: no saved passwords"; continue; }
    n=$(python3 -I -c 'import json,sys,re; print(sum(1 for l in json.load(open(sys.argv[1])).get("logins",[]) if re.match(r"^(imap|smtp|mailbox|pop3)://([^/]*\.)?group4\.umons(:\d+)?$", l.get("hostname",""))))' "$L")
    if [ "$n" = 0 ]; then echo "   RESULT: nothing to do (no saved password for group4.umons)"; continue; fi
    echo "   $n saved passwords for the group4.umons servers: after this Thunderbird asks the password once for each"
    echo "   account on those servers (type it, tick 'Use Password Manager')."
    if ask "Delete these $n saved passwords (copy of logins.json first)?"; then
        while pgrep -u "$(id -u)" thunderbird >/dev/null 2>&1; do
            ask "Thunderbird is open: close it (File > Quit), then answer y to go on" || { echo "   RESULT: skipped (Thunderbird open)"; continue 2; }
        done
        K=$HOME/tb-backup-$(date +%F_%H%M%S); mkdir -p "$K" && chmod 700 "$K" && cp -p "$L" "$K/" || { echo "   backup failed: nothing changed"; continue; }
        python3 -I - "$L" <<'EOF'
import json, sys, re
f = sys.argv[1]; d = json.load(open(f))
d["logins"] = [l for l in d.get("logins", []) if not re.match(r"^(imap|smtp|mailbox|pop3)://([^/]*\.)?group4\.umons(:\d+)?$", l.get("hostname", ""))]
with open(f, "w") as o: json.dump(d, o, separators=(",", ":"))
EOF
        m=$(python3 -I -c 'import json,sys,re; print(sum(1 for l in json.load(open(sys.argv[1])).get("logins",[]) if re.match(r"^(imap|smtp|mailbox|pop3)://([^/]*\.)?group4\.umons(:\d+)?$", l.get("hostname",""))))' "$L")
        if [ "$m" = 0 ] && python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$L" 2>/dev/null; then
            echo "   RESULT: done ($n deleted, other saved passwords kept). Backup: $K/logins.json"
            echo "   way back (Thunderbird closed): cp -p $K/logins.json $L"
        else
            cp -p "$K/logins.json" "$L"; echo "   RESULT: FAILED: logins.json put back as it was"
        fi
    else
        echo "   RESULT: skipped (N)"
    fi
done
echo
echo "== Then: open Thunderbird, select the Inbox of the account, Get Messages, type the password, tick 'Use Password"
echo "   Manager'; send a test mail: the copy must go in Sent. Fix what step 1 marked with <-- in Account Settings."
[ -n "$TB_EMBED" ] || echo "== End."
