#!/bin/sh
# SIEM (VM 407, LAN): repairs the half-done Wazuh installs of 2026-12-02 and installs Wazuh all-in-one again,
# everything on one disk (recommended) or with the data of the indexer on the second disk. One step at a time:
#   0. disks: grow the system partition after a resize in PVE, release the empty second disk (umount, fstab),
#      remove old kernels and the package cache; stop if less than 12 GB are free;
#   1. stop what is left running (manager, API, Filebeat), so that the ports 1514, 1515, 55000 are free;
#   2. undo the bind mount of /usr/share/wazuh-dashboard (it made the package impossible to remove);
#   3. remove the Wazuh packages (the dashboard was half removed, state rH);
#   4. remove the leftovers of the previous attempts (configuration saved first);
#   5. install Wazuh 4.14 all-in-one with the official assistant (20-30 minutes);
#   6. move the data of the indexer to /srv/wazuh-data/wazuh-indexer (path.data), so the system disk stays ~70 %;
#   7. checks.
# Each step: state, reason, confirmation [y/N], backup in /root/fixes-backup-<date>, change, check.
# Unattended: sudo sh siem.sh --yes  (every step answered yes; the second disk is released only if empty, then
# delete it in PVE; it stops before installing if ports or old folders are still there; the result of the checks is
# written on the Desktop of the user, without passwords).
# Started by checks/state.sh on the SIEM (question at the end: y = step by step, a = automatic), or by hand:
#   cd /tmp && curl -sSO https://raw.githubusercontent.com/7i77ux/group4-welcome/main/fixes/siem.sh && sudo sh siem.sh
# Manual steps: DOCUMENTATION.md 10.33 (and the guide Guida_SIEM_Wazuh.md).
set -u
[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh $0"; exit 1; }
AUTO=no; [ "${1:-}" = --yes ] && AUTO=yes
IP=$(ip -4 -o addr show | awk '$2!="lo" {split($4,a,"/"); print a[1]}' | head -n 1)
case "$IP" in
    10.4.1.*) ;;
    *) echo "ERROR: this is not the SIEM (address $IP, expected 10.4.1.x in the LAN)." >&2; exit 1 ;;
esac
if mountpoint -q /srv/wazuh-data; then
    TWO=yes
else
    TWO=no
    if [ "$AUTO" = yes ]; then
        [ -f /var/log/wazuh-install.log ] || { echo "ERROR: automatic mode only on the SIEM (no /var/log/wazuh-install.log here)." >&2; exit 1; }
        echo "One disk only (no /srv/wazuh-data): SIEM recognised by its LAN address and its Wazuh install log."
    else
        printf 'No second disk on /srv/wazuh-data: one disk only (everything on /). Is this the SIEM, VM 407 (%s, %s)? [y/N] ' "$(hostname)" "$IP"
        read -r a; { [ "$a" = y ] || [ "$a" = Y ]; } || { echo "Stopped."; exit 1; }
    fi
fi
VER=4.14
DATA=/srv/wazuh-data/wazuh-indexer
BK=/root/fixes-backup-$(date +%Y%m%d-%H%M)
WORK=/root/wazuh-install
ask() { printf '%s [y/N] ' "$1"; if [ "$AUTO" = yes ]; then echo "y (automatic)"; return 0; fi; read -r a; [ "$a" = y ] || [ "$a" = Y ]; }
# choices that cannot be undone: in automatic mode the answer is no
ask_keep() { printf '%s [y/N] ' "$1"; if [ "$AUTO" = yes ]; then echo "n (automatic: kept)"; return 1; fi; read -r a; [ "$a" = y ] || [ "$a" = Y ]; }
ports() { ss -Htlnp | awk '{n=$4; sub(/.*:/,"",n); if (n ~ /^(443|1514|1515|9200|55000)$/) {split($6,a,"\""); print n"/"a[2]}}' | sort -u | tr '\n' ' '; }
pkgs() { dpkg -l 'wazuh*' 'filebeat' 2>/dev/null | awk '$2 ~ /^(wazuh|filebeat)/ && $1 != "un" {print $2"["$1"]"}' | tr '\n' ' '; }

echo "== SIEM $(hostname), $IP"
echo "   disks: system $(df -h / | awk 'NR==2 {print $3" used of "$2", "$4" free"}')$( [ "$TWO" = yes ] && df -h /srv/wazuh-data | awk 'NR==2 {print "; data "$3" used of "$2", "$4" free"}')"
echo "   RAM $(free -h | awk '/^Mem/ {print $2}'), $(nproc) cores; Wazuh packages: $(pkgs); ports in use: $(ports)"
ask "Did you take a PVE snapshot of the SIEM?" || { echo "Take it first: PVE > VM 407 > Snapshots > Take Snapshot."; exit 1; }
mkdir -p "$BK" && chmod 700 "$BK"

echo
echo "== Step 0/7: disks (programs, vulnerability data of the manager and data of the indexer need room)"
ROOTDEV=$(findmnt -n -o SOURCE /)
DISK=/dev/$(lsblk -no PKNAME "$ROOTDEV" | head -n 1)
PART=$(echo "$ROOTDEV" | grep -oE '[0-9]+$')
DSIZE=$(lsblk -bdno SIZE "$DISK"); PSIZE=$(lsblk -bdno SIZE "$ROOTDEV")
UNALLOC=$(( (DSIZE - PSIZE) / 1073741824 ))
gfree() { df -Pk / | awk 'NR==2 {print int($4/1024/1024)}'; }
echo "   system disk $DISK $((DSIZE / 1073741824)) GB, partition $ROOTDEV $((PSIZE / 1073741824)) GB, not yet used: $UNALLOC GB; free on /: $(gfree) GB"
# a. grow the system partition into the space added in PVE
if [ "$UNALLOC" -ge 1 ]; then
    echo "   Why: the disk was enlarged in PVE but the partition and its file system still have the old size."
    if ask "   a. Grow $ROOTDEV to the whole disk (online, no reboot)?"; then
        command -v growpart >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q cloud-guest-utils >/dev/null 2>&1
        before=$(gfree)
        growpart "$DISK" "$PART" && resize2fs "$ROOTDEV" >/dev/null 2>&1
        [ "$(gfree)" -gt "$before" ] && echo "   done: free on / now $(gfree) GB (was $before)" || echo "   ERROR: the partition did not grow (growpart $DISK $PART; resize2fs $ROOTDEV)"
    fi
fi
# b. release the second disk if it holds nothing
if [ "$TWO" = yes ]; then
    USED=$(du -smx /srv/wazuh-data 2>/dev/null | cut -f1)
    echo "   second disk on /srv/wazuh-data: ${USED} MB used ($(ls -A /srv/wazuh-data 2>/dev/null | grep -v lost+found | tr '\n' ' '))"
    if [ "${USED:-0}" -lt 200 ]; then
        echo "   Why: with everything on one disk there are no mounts or links in the Wazuh folders (what broke the"
        echo "        installs of 2026-12-02) and the group uses less of its 200 GB."
        if ask "   b. Release it (umount, line out of /etc/fstab; you delete the disk in PVE afterwards)?"; then
            cp -a /etc/fstab "$BK/fstab.disk"
            umount /srv/wazuh-data && grep -v 'wazuh-data' "$BK/fstab.disk" > "$BK/fstab.disk.new" && cat "$BK/fstab.disk.new" > /etc/fstab && systemctl daemon-reload
            if mountpoint -q /srv/wazuh-data || grep -q 'wazuh-data' /etc/fstab; then
                echo "   ERROR: still mounted or still in /etc/fstab; /etc/fstab restored"; cat "$BK/fstab.disk" > /etc/fstab
            else
                rmdir /srv/wazuh-data 2>/dev/null; TWO=no
                echo "   done: released. In PVE, when you want: SIEM > Hardware > the 60 GB disk > Detach, then select 'Unused Disk' > Remove"
            fi
        fi
    else
        echo "   kept: it holds data (more than 200 MB)"
    fi
fi
# c. room taken by old kernels and the package cache
echo "   Why: old kernels and downloaded packages take room on / (the log of 2026-12-04 lists kernels 7.0.0-30 as not needed)."
if ask "   c. Remove old kernels and unused packages, empty the package cache?"; then
    before=$(gfree)
    DEBIAN_FRONTEND=noninteractive apt-get -y -q autoremove >/dev/null 2>&1; apt-get clean
    echo "   done: free on / now $(gfree) GB (was $before)"
fi
# d. enough room?
if [ "$(gfree)" -lt 12 ]; then
    echo "   STOP: $(gfree) GB free on /, at least 12 GB needed. In PVE: SIEM > Hardware > the system disk ($((DSIZE / 1073741824)) GB)"
    echo "         > Disk Action > Resize > +35 GiB (one disk of 60 GB) or +15 GiB (if you keep the second disk),"
    echo "         then run this script again: step 0a grows the partition."
    exit 1
fi

echo
echo "== Step 1/7: processes left running"
P=$(pgrep -af '/var/ossec|filebeat|wazuh-indexer|wazuh-dashboard|opensearch' | grep -v -E "siem\.sh|pgrep")
if [ -z "$P" ]; then
    echo "   already done (nothing running)"
else
    echo "$P" | cut -c1-120 | sed 's/^/   /'
    echo "   Why: the manager of a failed install still holds the ports 1515 and 55000: every new install stops there."
    if ask "   Stop them?"; then
        for pat in /var/ossec filebeat /usr/share/wazuh-indexer /usr/share/wazuh-dashboard; do
            for pid in $(pgrep -f "$pat"); do [ "$pid" != "$$" ] && kill -KILL "$pid" 2>/dev/null; done
        done
        sleep 3
        [ -z "$(ports)" ] && echo "   done: ports 443 1514 1515 9200 55000 free" || echo "   WARN: still in use: $(ports)"
    fi
fi

echo
echo "== Step 2/7: bind mount of /usr/share/wazuh-dashboard"
M=$(findmnt -n -o SOURCE /usr/share/wazuh-dashboard 2>/dev/null)
F=$(grep -n 'wazuh-dashboard' /etc/fstab)
if [ -z "$M$F" ]; then
    echo "   already done (not mounted, nothing in /etc/fstab)"
else
    echo "   mounted from: ${M:-no}; lines in /etc/fstab: ${F:-none}"
    echo "   Why: dpkg cannot delete a mount point, so the dashboard package stays half removed. The dashboard does not"
    echo "        need the second disk (1.1 GB, it does not grow): the data that grows is the indexer's (step 6)."
    if ask "   Unmount it and remove its line from /etc/fstab (copy in $BK/fstab)?"; then
        cp -a /etc/fstab "$BK/fstab"
        [ -n "$F" ] && grep -v 'wazuh-dashboard' "$BK/fstab" > "$BK/fstab.new" && cat "$BK/fstab.new" > /etc/fstab && systemctl daemon-reload
        # the bind mount may be stacked (fstab + by hand): unmount every layer, lazily if busy
        i=0
        while findmnt -n /usr/share/wazuh-dashboard >/dev/null 2>&1 && [ $i -lt 5 ]; do
            umount /usr/share/wazuh-dashboard 2>/dev/null || umount -l /usr/share/wazuh-dashboard
            i=$((i+1))
        done
        if findmnt -n /usr/share/wazuh-dashboard >/dev/null || grep -q 'wazuh-dashboard' /etc/fstab || ! grep -q 'wazuh-data' /etc/fstab; then
            echo "   ERROR: check failed, /etc/fstab restored"; cat "$BK/fstab" > /etc/fstab
        else
            echo "   done: not mounted; /etc/fstab keeps the second disk: $(grep 'wazuh-data' /etc/fstab | tr -s ' ')"
        fi
    fi
fi

echo
echo "== Step 3/7: Wazuh packages"
W=$(pkgs)
if [ -z "$W" ]; then
    echo "   already done (no Wazuh package)"
else
    echo "   $W (ii = installed; rH, iH, iU, iF = half installed or broken)"
    echo "   dpkg --audit: $(dpkg --audit 2>/dev/null | grep -E '^ [a-z0-9]' | awk '{print $1}' | tr '\n' ' ')"
    echo "   Why: the new install must start from zero; a broken package also blocks apt."
    if ask "   Remove them (purge)?"; then
        for p in $(dpkg -l 'wazuh*' 'filebeat' 2>/dev/null | awk '$2 ~ /^(wazuh|filebeat)/ && $1 != "un" {print $2}'); do
            dpkg --purge --force-remove-reinstreq --force-depends "$p" >/dev/null 2>&1 \
                || dpkg --purge --force-all "$p" >/dev/null 2>&1 || echo "   WARN: dpkg could not purge $p"
        done
        DEBIAN_FRONTEND=noninteractive apt-get -f install -y -q >/dev/null 2>&1
        [ -z "$(pkgs)" ] && [ -z "$(dpkg --audit 2>/dev/null)" ] && echo "   done: no Wazuh package, dpkg clean" \
            || echo "   WARN: left: $(pkgs); dpkg --audit: $(dpkg --audit 2>/dev/null | head -n 3 | tr '\n' ' ')"
    fi
fi

echo
echo "== Step 4/7: leftovers of the previous attempts"
L=""
for d in /var/ossec /etc/wazuh-indexer /etc/wazuh-dashboard /etc/filebeat /usr/share/wazuh-indexer /usr/share/wazuh-dashboard \
         /usr/share/filebeat /var/lib/wazuh-indexer /var/lib/wazuh-dashboard /var/lib/filebeat /var/log/wazuh-indexer \
         /var/log/wazuh-dashboard /var/log/filebeat /srv/wazuh-data/wazuh-dashboard "$DATA" \
         /etc/apt/sources.list.d/wazuh.list /usr/share/keyrings/wazuh.gpg; do
    [ -e "$d" ] && L="$L $d"
done
OLD=$(ls /home/*/wazuh-install-files.tar /home/*/*/wazuh-install-files.tar /root/wazuh-install-files.tar "$WORK/wazuh-install-files.tar" 2>/dev/null | tr '\n' ' ')
if [ -z "$L$OLD" ]; then
    echo "   already done"
else
    for d in $L; do echo "   $d ($(du -sh "$d" 2>/dev/null | cut -f1))"; done
    [ -n "$OLD" ] && echo "   old password files of failed installs: $OLD"
    echo "   Why: files of the failed installs confuse the new one (old certificates, old passwords, half data)."
    echo "        The configuration folders and the old password files are saved in $BK first."
    if ask "   Remove them?"; then
        tar -czf "$BK/wazuh-leftover-config.tgz" /etc/wazuh-indexer /etc/wazuh-dashboard /etc/filebeat /var/ossec/etc 2>/dev/null
        for f in $OLD; do mv "$f" "$BK/old-$(echo "$f" | tr / _)"; done
        for d in $L; do
            if findmnt -n "$d" >/dev/null 2>&1; then echo "   SKIPPED $d: still a mount point (redo step 2)"; continue; fi
            rm -rf -- "$d"
        done
        left=""; for d in $L; do [ -e "$d" ] && left="$left $d"; done
        [ -z "$left" ] && echo "   done: removed; configuration copy $BK/wazuh-leftover-config.tgz" || echo "   ERROR: still there:$left"
    fi
fi

echo
echo "== Step 5/7: install Wazuh $VER all-in-one"
if [ "$(systemctl is-active wazuh-manager 2>/dev/null)" = active ] && [ "$(systemctl is-active wazuh-indexer 2>/dev/null)" = active ] \
   && [ "$(systemctl is-active wazuh-dashboard 2>/dev/null)" = active ]; then
    echo "   already installed and running"
else
    FREE=$(df -Pk / | awk 'NR==2 {print int($4/1024/1024)}')
    echo "   free on the system disk: ${FREE} GB (needed: at least 12 GB: packages, their apt cache, and the vulnerability"
    echo "   data that the manager downloads into /var/ossec as soon as it starts); ports in use: $(ports)"
    if [ "$FREE" -lt 12 ]; then
        echo "   STOP: less than 12 GB free on /. On 2026-12-04 the install filled the disk with 9 GB free and rolled back."
        echo "   Enlarge the system disk first (PVE: Hardware > the system disk > Resize; then"
        echo "   sudo growpart /dev/sda 2 && sudo resize2fs /dev/sda2), or free space (sudo apt-get clean)."
        exit 1
    fi
    [ -n "$(ports)" ] && echo "   WARN: ports still in use: the assistant will stop. Redo step 1."
    [ -e /usr/share/wazuh-dashboard ] && echo "   WARN: /usr/share/wazuh-dashboard still exists: the assistant will say 'Wazuh dashboard already installed'. Redo steps 2 and 4."
    if [ "$AUTO" = yes ] && { [ -n "$(ports)" ] || [ -e /usr/share/wazuh-dashboard ]; }; then
        echo "   STOP (automatic mode): the install would fail. Run the script again step by step and send the output."
        exit 1
    fi
    echo "   Why: official installation assistant (indexer, server, dashboard, Filebeat, certificates). 20-30 minutes:"
    echo "        do not close this window. At the end it prints the password of 'admin': write it in NOTES 1 only."
    if ask "   Start the installation?"; then
        mkdir -p "$WORK" && chmod 700 "$WORK" && cd "$WORK" || exit 1
        curl -sSO "https://packages.wazuh.com/$VER/wazuh-install.sh" || { echo "   ERROR: download of wazuh-install.sh failed"; exit 1; }
        echo "   wazuh-install.sh sha256 $(sha256sum wazuh-install.sh | cut -c1-16)..."
        if bash ./wazuh-install.sh -a; then
            chmod 600 "$WORK/wazuh-install-files.tar" 2>/dev/null
            apt-get clean
            sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list 2>/dev/null && apt-get update -q >/dev/null 2>&1
            echo "   done: installed; passwords in $WORK/wazuh-install-files.tar (root only); Wazuh repository disabled"
            echo "   to read the passwords again: tar -O -xf $WORK/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
        else
            echo "   ERROR: the assistant failed. Last lines of /var/log/wazuh-install.log:"
            grep -E 'ERROR|WARNING|No space|recommended' /var/log/wazuh-install.log | tail -n 8 | sed -E 's/([Pp]assword[=: ]+)[^ ]+/\1*****/g' | sed 's/^/     /'
            echo "   If it says the operating system is not supported: cd $WORK && sudo bash ./wazuh-install.sh -a -i"
            echo "   Then run this script again (steps 1-4 clean what the failed install left)."
            exit 1
        fi
    fi
fi

echo
echo "== Step 6/7: data of the indexer on the second disk"
CONF=/etc/wazuh-indexer/opensearch.yml
CUR=$(grep -h '^path.data' "$CONF" 2>/dev/null | awk '{print $2}')
if [ "$TWO" = no ]; then
    echo "   skipped: one disk only, the data of the indexer stays on / ($(df -h / | awk 'NR==2 {print $4}') free)"
elif [ ! -f "$CONF" ]; then
    echo "   skipped: the indexer is not installed (step 5)"
elif [ "$CUR" = "$DATA" ]; then
    echo "   already done: path.data = $DATA"
else
    echo "   now: path.data = ${CUR:-/var/lib/wazuh-indexer (default)}, $(du -sh "${CUR:-/var/lib/wazuh-indexer}" 2>/dev/null | cut -f1); target $DATA ($(df -h /srv/wazuh-data | awk 'NR==2 {print $4}') free)"
    echo "   Why: the data of the indexer grows every day; on the system disk it would pass 85 % within days and the"
    echo "        indexer would stop writing alerts. The second disk has 56 GB free."
    if ask "   Move it (the indexer stops for about a minute)?"; then
        cp -a "$CONF" "$BK/opensearch.yml"
        systemctl stop wazuh-indexer
        mkdir -p "$DATA"
        cp -a "${CUR:-/var/lib/wazuh-indexer}/." "$DATA/" && chown -R wazuh-indexer:wazuh-indexer "$DATA" && chmod 750 "$DATA"
        if grep -q '^path.data' "$CONF"; then sed -i "s|^path.data:.*|path.data: $DATA|" "$CONF"; else echo "path.data: $DATA" >> "$CONF"; fi
        systemctl start wazuh-indexer
        n=0; while [ $n -lt 24 ] && ! ss -Htln | grep -q ':9200 '; do sleep 5; n=$((n+1)); done
        if [ "$(systemctl is-active wazuh-indexer)" = active ] && ss -Htln | grep -q ':9200 '; then
            echo "   done: indexer active on 9200 with path.data = $DATA ($(du -sh "$DATA" | cut -f1)); the old copy stays in ${CUR:-/var/lib/wazuh-indexer} (remove it later)"
        else
            echo "   ERROR: the indexer did not start with the new folder: configuration restored, indexer restarted on the old folder"
            cp -a "$BK/opensearch.yml" "$CONF"
            systemctl restart wazuh-indexer
            journalctl -u wazuh-indexer -n 5 --no-pager | sed 's/^/     /'
        fi
    fi
fi

echo
echo "== Step 7/7: checks"
U=${SUDO_USER:-}; { [ -z "$U" ] || [ "$U" = root ]; } && U=$(getent passwd 1000 | cut -d: -f1)
DESK=$(sudo -u "$U" xdg-user-dir DESKTOP 2>/dev/null); [ -d "$DESK" ] || DESK=$(getent passwd "$U" | cut -d: -f6)/Desktop
RES=$DESK/siem-result-$(date +%F_%H%M).txt
{
for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do printf '   %-16s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null)"; done
echo "   ports: $(ports)"
echo "   disks: system $(df -h / | awk 'NR==2 {print $5" used, "$4" free"}')$( [ "$TWO" = yes ] && df -h /srv/wazuh-data | awk 'NR==2 {print "; data "$5" used, "$4" free"}')"
echo "   dpkg --audit: $( [ -z "$(dpkg --audit 2>/dev/null)" ] && echo clean || echo 'NOT clean' )"
[ -f /etc/wazuh-dashboard/certs/dashboard.pem ] && echo "   dashboard: https://$IP  certificate SHA-256 $(openssl x509 -noout -fingerprint -sha256 -in /etc/wazuh-dashboard/certs/dashboard.pem | cut -d= -f2)"
echo "   (compare that fingerprint in Firefox before accepting the warning; user admin, password printed by the install)"
echo "   password of admin and of the other users: sudo tar -O -xf $WORK/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
} | tee "$RES"
chown "$U:" "$RES" 2>/dev/null; chmod 600 "$RES"
echo "== Result also on the Desktop of $U: $RES"
echo "== Backups: $BK"
echo "== Next: pfSense rule DMZ -> $IP TCP 1514-1515, agents on welcome and ns1 (guide, parts G and H); mother on the SIEM."
