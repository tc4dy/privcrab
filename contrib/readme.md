# hooks and service templates

- `networkmanager/90-privcrab`: copy to `/etc/NetworkManager/dispatcher.d/` as root-owned `0755`. Rotates MAC and hostname on every interface up event.
- `dhcpcd/99-privcrab`: copy to `/lib/dhcpcd/dhcpcd-hooks/` or `/usr/lib/dhcpcd/dhcpcd-hooks/`. Rotates hostname and MAC once per boot after the first lease.
- `scripts/privcrab-resume.sh`: copy to `/usr/local/bin/` and enable `systemd/privcrab-resume.service` to refresh identifiers after suspend.
- `systemd/privcrab-rotate@.service`: `systemctl enable --now privcrab-rotate@wlan0.service` for jittered background rotation.
- `runit/privcrab-rotate/run`: copy directory to `/etc/sv/privcrab-rotate` and link into `/var/service/`. Override `PRIVCRAB_IFACE`, `PRIVCRAB_MIN`, `PRIVCRAB_MAX` in `/etc/sv/privcrab-rotate/env` or the run script.
- `openrc/privcrab-rotate`: copy to `/etc/init.d/privcrab-rotate` and run `rc-update add privcrab-rotate default`.
