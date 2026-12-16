#!/usr/bin/env bash
set -u

iface="$(ip -o route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')"
if [ -z "$iface" ]; then
    exit 0
fi

/usr/local/bin/privcrab mac spoof --iface "$iface" >/dev/null 2>&1 || true
/usr/local/bin/privcrab hostname randomize >/dev/null 2>&1 || true
exit 0
