#!/bin/sh
# Read-only: state of this VM and what was done on it, also by others (any VM: SIEM, welcome, ns1, test...).
# Identity, resources, network, accounts; packages installed or removed (apt history), sudo commands with user
# and time, configuration files changed, services, ports, SSH; Wazuh if installed; signs of ice and the backdoor.
# Passwords are masked; nothing is changed. Only on the SIEM (LAN address and a Wazuh install log or /srv/wazuh-data) it asks
# at the end whether to start fixes/siem.sh, but only if Wazuh is not complete; on every VM it then lists the scripts
# we downloaded (this one included) and asks once whether to delete them. Nothing happens without 'y' (or 'a'). The report is also saved on the Desktop of the user who ran sudo
# (state-<date>_<time>-<host>.txt, readable only by that user), to open with a double click.
# Run it as root:
#   cd /root && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/checks/state.sh && sha256sum state.sh && sh state.sh
# Optional: number of days to look back (default 14):  sh state.sh 30
# Manual steps: DOCUMENTATION.md 10.32.
set -u
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
DAYS=${1:-14}
H=$(hostname)
umask 077
# report on the Desktop of the user who called sudo (or of the first user), owned by that user
U=${SUDO_USER:-}
{ [ -z "$U" ] || [ "$U" = root ]; } && U=$(getent passwd 1000 | cut -d: -f1)
UH=$(getent passwd "$U" | cut -d: -f6)
DESK=$(sudo -u "$U" xdg-user-dir DESKTOP 2>/dev/null)
[ -d "$DESK" ] || DESK=$UH/Desktop
[ -d "$DESK" ] || DESK=$UH
OUT=$DESK/state-$(date +%F_%H%M)-$H.txt

# hide passwords in command lines and logs
mask() {
    sed -E -e 's/( -p|--password[= ]|[Pp]assword[=: ]+|IDENTIFIED BY +|passwd -[0-9a-z]+ +)[^ ;|]+/\1*****/g' \
           -e 's/(echo +)[^|]*(\| *(chpasswd|sudo -S|passwd))/\1*****\2/g'
}
p() { printf '   %-26s %s\n' "$1" "$2"; }

{
echo "== State of $H on $(date '+%F %T') (look back: $DAYS days)"

echo "-- identity"
p "system" "$(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"
p "up since" "$(uptime -s)"
p "last boots" "$(journalctl --list-boots --no-pager 2>/dev/null | tail -n 5 | awk '{print $4" "$5}' | tr '\n' ';')"
p "clock" "$(timedatectl show -p Timezone -p NTPSynchronized --value 2>/dev/null | tr '\n' ' ')"

echo "-- resources"
p "CPU" "$(nproc) cores"
p "RAM" "$(free -h | awk '/^Mem/ {print $2" total, "$3" used, "$7" available"}'); swap $(free -h | awk '/^Swap/ {print $2}')"
df -h -x tmpfs -x devtmpfs -x efivarfs | awk 'NR>1 {u=$5; sub(/%/,"",u); printf "   %-26s %s of %s used (%s), free %s%s\n", "disk "$6, $3, $2, $5, $4, (u+0>=85 ? "  << over 85%: the Wazuh indexer stops writing" : "")}'
p "disk layout" "$(lsblk -n -o NAME,SIZE,TYPE,MOUNTPOINTS | tr -s ' ' | tr '\n' ';')"
p "biggest in /var" "$(du -xsh /var/* 2>/dev/null | sort -h | tail -n 4 | awk '{print $2" "$1}' | tr '\n' ';')"

echo "-- network"
p "addresses" "$(ip -4 -br addr | awk '$1!="lo" {print $1" "$3}' | tr '\n' ';')"
p "cards (MAC)" "$(ip -br link | awk '$1!="lo" {print $1" "$3}' | tr '\n' ';')"
p "default route" "$(ip route | awk '/^default/ {print $3" dev "$5}')"
p "DNS servers" "$(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | tr '\n' ' ')$(resolvectl dns 2>/dev/null | awk -F': ' 'NF>1 && $2!="" {print "("$2")"}' | tr '\n' ' ')"
p "NetworkManager profiles" "$(nmcli -t -f NAME,DEVICE connection show 2>/dev/null | tr '\n' ' ') method $(nmcli -t -g ipv4.method connection show "$(nmcli -t -f NAME connection show --active 2>/dev/null | head -n 1)" 2>/dev/null)"

echo "-- accounts"
awk -F: '($3>=1000 && $3<65534) || ($3>0 && $3<1000 && $7 ~ /(ba|da|z)?sh$/) {print $1}' /etc/passwd | while read -r u; do
    p "$u" "uid $(id -u "$u"), groups $(id -nG "$u" | tr ' ' ','), password $(passwd -S "$u" | awk '{print $2}'), expires $(chage -l "$u" | awk -F': ' '/Account expires/ {print $2}')"
done
p "members of sudo" "$(getent group sudo | cut -d: -f4)"
x=$(journalctl --since "-$DAYS days" -o short-iso --no-pager 2>/dev/null | grep 'new user: name=' | sed -E 's/^([0-9T:-]{16}).*new user: name=([^,]+).*/\1 \2/' | tr '\n' ';')
p "accounts created" "${x:-none in $DAYS days}"
p "last logins" "$(last -n 6 -w 2>/dev/null | awk 'NF>3 && $1!="reboot" && $1!="wtmp" {print $1"@"$3" "$4" "$5" "$6" "$7}' | tr '\n' ';')"

echo "-- packages installed or removed (apt history, last $DAYS days)"
{ cat /var/log/apt/history.log 2>/dev/null; zcat /var/log/apt/history.log.*.gz 2>/dev/null; } \
  | awk '/^Start-Date:/ {d=$2" "substr($3,1,5)} /^Commandline:/ {c=substr($0,14)} /^Requested-By:/ {r=$2} /^End-Date:/ {print d" ["(r?r:"root")"] "c; c=""; r=""}' \
  | sort | awk -v since="$(date -d "-$DAYS days" +%F)" '$1>=since' | mask | uniq -c \
  | awk '{c=$1; $1=""; sub(/^ /,""); print "   " $0 (c>1 ? "  (x" c ")" : "")}' | tail -n 25

x=$(dpkg --audit 2>/dev/null | grep -E '^ [a-z0-9]' | awk '{print $1}' | sort -u | tr '\n' ' ')
p "broken packages" "${x:-none (dpkg --audit)}"

echo "-- commands run with sudo (last $DAYS days, last 40)"
journalctl _COMM=sudo --since "-$DAYS days" -o short-iso --no-pager 2>/dev/null | grep 'COMMAND=' \
  | sed -E 's/^([0-9T:-]{16})[^ ]* [^ ]+ sudo\[[0-9]+\]: +([^ ]+) : .*COMMAND=/\1 \2: /' \
  | grep -v -E 'state\.sh|incident\.sh' | mask | cut -c1-140 | uniq -c \
  | awk '{c=$1; $1=""; sub(/^ /,""); print "   " $0 (c>1 ? "  (x" c ")" : "")}' | tail -n 40

echo "-- configuration files changed in /etc (last $DAYS days)"
find /etc -type f -newermt "-$DAYS days" ! -path '*/ssl/certs/*' ! -name 'ld.so.cache' ! -name '*.dpkg-*' 2>/dev/null \
  -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort | tail -n 30 | sed 's/^/   /'

echo "-- services"
p "failed units" "$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
p "enabled services" "$(systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | sed 's/\.service$//' | tr '\n' ' ')"
x=$(find /etc/systemd/system -type f -newermt "-$DAYS days" 2>/dev/null | tr '\n' ' ')
p "units added ($DAYS days)" "${x:-none}"
p "listening TCP ports" "$(ss -Htlnp | awk '{n=$4; sub(/.*:/,"",n); split($6,a,"\""); print n"/"a[2]}' | sort -t/ -k1,1n -u | tr '\n' ' ')"
p "listening UDP ports" "$(ss -Hulnp | awk '{n=$4; sub(/.*:/,"",n); split($6,a,"\""); print n"/"a[2]}' | sort -t/ -k1,1n -u | tr '\n' ' ')"
o=$(grep -vE '^[[:space:]]*(#|$)|^(SHELL|PATH)=|run-parts' /etc/crontab | sort | uniq -c | tr -s ' ' | tr '\n' ';')
p "extra lines in /etc/crontab" "${o:-none}"

echo "-- SSH"
p "service" "$(systemctl is-active ssh 2>/dev/null), at boot $(systemctl is-enabled ssh 2>/dev/null)"
p "settings" "$(sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication) ' | tr '\n' ';')"
p "/etc/ssh/sshd_config" "$(stat -c '%s bytes, %y' /etc/ssh/sshd_config 2>/dev/null | cut -d. -f1)"
x=$(find /root /home -name 'authorized_keys*' 2>/dev/null | while read -r f; do echo "$f ($(grep -c . "$f") keys: $(awk '{print $NF}' "$f" | tr '\n' ' '))"; done | tr '\n' ';')
p "authorized keys" "${x:-none}"

echo "-- Suricata alerts (last $DAYS days)"
if [ -f /var/log/suricata/fast.log ]; then
    SINCE=$(date -d "-$DAYS days" +%Y%m%d)
    A=$(zcat -f /var/log/suricata/fast.log* 2>/dev/null | awk -v s="$SINCE" '{d=substr($1,7,4) substr($1,1,2) substr($1,4,2); if (d>=s) print}')
    p "alerts" "$(echo "$A" | grep -c .) since $(date -d "-$DAYS days" +%F); Suricata $(systemctl is-active suricata 2>/dev/null)"
    if [ -n "$A" ]; then
        echo "   most frequent signatures (count, [gid:sid:rev] name):"
        echo "$A" | awk -F'[[][*][*][]]' 'NF>2 {print $2}' | sed -E 's/^ +//; s/ +$//' | sort | uniq -c | sort -rn | head -n 10 | cut -c1-120 | sed 's/^/     /'
        echo "   most frequent sources (count, address):"
        echo "$A" | grep -oE '[}] [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -n 10 | sed 's/^/     /'
        echo "   first and last alert: $(echo "$A" | sed -n '1p;$p' | cut -c1-19 | tr '\n' ' ')"
    fi
else
    p "Suricata" "not installed on this VM"
fi

echo "-- Wazuh"
W=$(dpkg -l 'wazuh*' 'filebeat' 2>/dev/null | awk '$2 ~ /^(wazuh|filebeat)/ && $1 != "un" {print $2" "$3" ["$1"]"}')
if [ -n "$W" ]; then
    p "packages [state]" "$(echo "$W" | tr '\n' ';')"
    p "  state codes" "ii = installed, OK; rc = removed, settings left; rH iH iU iF = half installed or broken"
    for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat wazuh-agent; do
        [ -n "$(systemctl list-unit-files --no-legend "$s.service" 2>/dev/null)" ] \
            && p "$s" "$(systemctl is-active "$s"), at boot $(systemctl is-enabled "$s" 2>/dev/null)"
    done
    [ -x /var/ossec/bin/wazuh-control ] && p "version" "$(/var/ossec/bin/wazuh-control info 2>/dev/null | grep -i version | cut -d= -f2 | tr -d '"')"
    [ -x /var/ossec/bin/agent_control ] && p "agents" "$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -E '^ +ID' | sed -E 's/ +ID: ([0-9]+), Name: ([^,]+), IP: ([^,]+), (.*)/\1 \2 \3 \4/' | tr '\n' ';')"
    p "repository" "$(grep -h 'packages.wazuh.com' /etc/apt/sources.list.d/* 2>/dev/null | cut -c1-12 | tr '\n' ' ') (#deb = disabled)"
    p "install files" "$(ls -l /root/wazuh-install/wazuh-install-files.tar /root/wazuh-install-files.tar /home/*/wazuh-install-files.tar /home/*/*/wazuh-install-files.tar 2>/dev/null | awk '{print $1" "$3" "$NF}' | tr '\n' ';')"
    [ -f /etc/wazuh-dashboard/certs/dashboard.pem ] && p "dashboard certificate" "$(openssl x509 -noout -fingerprint -sha256 -in /etc/wazuh-dashboard/certs/dashboard.pem 2>/dev/null | cut -d= -f2 | cut -c1-23)..."
else
    p "packages" "none installed"
fi
x=$(ps -eo user=,comm= | grep -E 'wazuh|ossec|filebeat|opensearch|java|node' | sort | uniq -c | awk '{print $3"("$2")x"$1}' | tr '\n' ' ')
p "Wazuh processes running" "${x:-none}"
x=$(ss -Htlnp | awk '{n=$4; sub(/.*:/,"",n); if (n ~ /^(443|1514|1515|9200|9300|55000)$/) {split($6,a,"\""); print n"/"a[2]}}' | sort -u | tr '\n' ' ')
p "Wazuh ports in use" "${x:-none (443 1514 1515 9200 55000 free)}"
x=$(grep -h '^path.data' /etc/wazuh-indexer/opensearch.yml 2>/dev/null | awk '{print $2}')
d=${x:-/var/lib/wazuh-indexer}
if [ -d "$d" ]; then
    p "indexer data folder" "$d$( [ -z "$x" ] && echo ' (default)'): $(du -sh "$d" 2>/dev/null | cut -f1), on disk $(df -h "$d" | awk 'NR==2 {print $6" ("$5" used, "$4" free)"}')"
else
    p "indexer data folder" "$d does not exist yet"
fi
if [ -f /var/log/wazuh-install.log ]; then
    echo "   attempts in /var/log/wazuh-install.log (start, errors, warnings, end):"
    grep -E 'Starting Wazuh installation|ERROR|WARNING|Installation finished|Installation cleaned|--- Summary|No space' /var/log/wazuh-install.log \
      | mask | cut -c1-140 | uniq | tail -n 20 | sed 's/^/     /'
fi

echo "-- signs of ice and of the backdoor (details: sh incident.sh --summary)"
p "mother" "$(getent passwd mother >/dev/null && echo "groups $(id -nG mother | tr ' ' ','), password $(passwd -S mother | awk '{print $2}')" || echo absent)"
p "aptusr" "$(getent passwd aptusr >/dev/null && echo "groups $(id -nG aptusr | tr ' ' ','), password $(passwd -S aptusr | awk '{print $2}')" || echo absent)"
p "ice in crontab / running" "$(grep -c '/usr/local/bin/ice' /etc/crontab) lines / $(pgrep -fc '^python3 /usr/local/bin/ice') copies"
p "mother SSH logins ($DAYS days)" "$(journalctl -u ssh --since "-$DAYS days" --no-pager 2>/dev/null | grep -c 'Accepted password for mother')"
} 2>&1 | tee "$OUT"
chown "$U:" "$OUT" 2>/dev/null
echo
echo "== Saved on the Desktop of $U: $OUT (double click to open it)"

# only on the SIEM, and only if Wazuh is not complete: offer the installer, never without asking
if ip -4 -o addr show | grep -q ' 10\.4\.1\.' && { mountpoint -q /srv/wazuh-data 2>/dev/null || [ -f /var/log/wazuh-install.log ]; }; then
    ok=yes
    for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do [ "$(systemctl is-active "$s" 2>/dev/null)" = active ] || ok=no; done
    echo
    if [ "$ok" = yes ]; then
        echo "This is the SIEM: Wazuh is installed and running, nothing to repair."
    else
        printf 'This is the SIEM and Wazuh is not complete. Install or repair it now with fixes/siem.sh? y = step by step, a = automatic (you can leave), N = no: '
        read -r a
        MODE=none
        case "$a" in
            y|Y) MODE="" ;;
            a|A) MODE=--yes ;;
        esac
        if [ "$MODE" != none ]; then
            curl -sSf -o /tmp/siem.sh https://raw.githubusercontent.com/7i77ux/group4-welcome/main/fixes/siem.sh \
                && echo "   fixes/siem.sh downloaded, sha256 $(sha256sum /tmp/siem.sh | cut -c1-16)..." && sh /tmp/siem.sh $MODE
        fi
    fi
fi

# on every VM: delete the scripts we downloaded (this one included); evidence, backups, reports and the Wazuh
# password files are never touched
DL=$(find /tmp /root /home -maxdepth 3 -type f \( -name incident.sh -o -name state.sh -o -name siem.sh \
        -o -name cleanup_repo.sh -o -name index.md -o -name join.md -o -name wazuh-install.sh \) \
        ! -path '/root/evidence*' ! -path '/root/fixes-backup-*' ! -path '/root/wazuh-install/*' \
        ! -path '*/group4-welcome/*' 2>/dev/null)
echo
if [ -z "$DL" ]; then
    echo "No downloaded script left on this VM."
else
    echo "Scripts downloaded on this VM (copies: they can be downloaded again at any time):"
    echo "$DL" | while read -r f; do echo "   $f"; done
    printf 'Delete these %s files now? Evidence, backups, the reports on the Desktop and /root/wazuh-install are kept. [y/N] ' "$(echo "$DL" | wc -l)"
    read -r a
    if [ "$a" = y ] || [ "$a" = Y ]; then
        echo "$DL" | while read -r f; do [ -n "$f" ] && rm -f -- "$f"; done
        left=$(echo "$DL" | while read -r f; do [ -e "$f" ] && echo "$f"; done)
        [ -z "$left" ] && echo "   done: deleted" || echo "   ERROR: still there: $left"
    fi
fi
