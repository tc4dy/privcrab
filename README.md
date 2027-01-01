<div align="center">
  <h1>PrivCrab - Linux-first Network Privacy (MAC, DNS, LeakTest etc.) Rust Cli-Toolkit</h1>

  [![Tests](https://github.com/tc4dy/privcrab/actions/workflows/ci.yml/badge.svg)](https://github.com/tc4dy/privcrab/actions/workflows/ci.yml)
  ![Rust](https://img.shields.io/badge/rust-1.74%2B-orange.svg) 
  ![License: MIT](https://img.shields.io/badge/license-MIT-purple.svg) 
  ![Network](https://img.shields.io/badge/Network-Privacy-turquoise)

  <img src="photos/privcrab_banner.png" alt="PrivCrab Banner" width="100%">
</div>

---

**PrivCrab** is a Linux-first command-line utility for hardening your network privacy. It provides granular control over hardware addresses, DNS queries, system hostnames, and your IPv4/IPv6 leak surface.

Your network footprint often leaks more than you intend: hardware identifiers in MAC addresses, plaintext DNS queries, predictable hostnames, and unencrypted traffic paths. PrivCrab allows you to inspect what the outside world sees and spoof or restore these identifiers.

It operates entirely locally. There is no telemetry or analytics, and it makes no network calls beyond those required when you explicitly run a leak test or verify a DNS provider.

<div align="center">
  <img src="photos/privcrab.png" alt="PrivCrab Logo" width="340">
</div>

---

## Table of Contents >

- [Features](#features)
- [Why Linux-First?](#why-linux-first)
- [Installation](#installation)
  - [1. Install System Dependencies](#1-install-system-dependencies)
  - [2. Quick Install Script](#2-quick-install-script-build-from-source)
  - [3. Pre-compiled Binaries](#3-pre-compiled-binaries)
  - [4. Manual Build](#4-manual-build)
- [Privilege Model](#privilege-model)
- [Usage](#usage)
  - [Example Output](#example-output)
  - [1. Leak Test](#1-leak-test)
  - [2. MAC Spoofing](#2-mac-spoofing)
  - [3. DNS over HTTPS / TLS](#3-dns-over-https--tls)
  - [4. Hostname Randomization](#4-hostname-randomization)
  - [5. Probe Monitoring](#5-probe-monitoring-experimental)
- [Privacy and Safety Notes](#privacy-and-safety-notes)

---

## Features [>/]

PrivCrab is designed to handle specific network footprint issues without
bloating the binary.

- **Hardware Address Spoofing:** Changes the hardware address (MAC) of
  any interface. You can generate completely random locally administered
  addresses or choose specific vendor OUIs (Apple, Intel, Cisco, etc.)
  to blend in. PrivCrab saves the original MAC to a state file, clears
  stale DHCP DUID/lease identities on change, and can rotate the address
  at jittered intervals in the foreground or with `--background`.
- **Kill-Switch and Leak Guard:** `mac spoof` and `dns set` arm a
  transient nftables (or iptables) guard while changes are applied.
  `--strict-killswitch` installs a persistent output drop rule that only
  allows loopback and VPN/Tor interfaces (`wg*`, `tun*`, `tailscale*`,
  `proton*`); manage it with `privcrab killswitch on|off|status`.
- **Encrypted DNS (DoH / DoT):** Verifies a DNS provider using an
  encrypted query, then switches the resolver without depending on
  `systemd-resolved`. DoH and DoT run through an embedded local
  forwarder on `127.0.0.1:53`, `/etc/resolv.conf` is locked with
  `chattr +i`, and a rollback restores the previous configuration if
  validating the new resolver fails. On `systemd-resolved` systems DoH
  uses the same forwarder through `resolvectl` and DoT uses resolved's
  native DNS-over-TLS.
- **Hostname Randomization:** Generates a plausible hostname (e.g.,
  `quiet-node-a3f2`), applies it to the kernel, updates `/etc/hostname`,
  and rewrites the `127.0.1.1` entry in `/etc/hosts`. The original
  `/etc/hosts` file is saved so `hostname restore` puts it back.
- **IPv6, TTL and Sysctl Controls:** `privcrab ipv6 --disable` turns off
  IPv6 on all interfaces, `privcrab ipv6 --privacy` prefers RFC 4941
  temporary addresses, and `privcrab ttl --set 128` changes the default
  IPv4 TTL. Values are persisted in `/etc/sysctl.d/99-privcrab.conf`.
- **Offline Audit:** `privcrab audit --offline` reads `/proc/net/*`
  sockets and routes, `/etc/resolv.conf` and sysctl values without
  sending any packets, and reports listeners exposed to non-loopback
  addresses.
- **Leak Detection:** Queries multiple external endpoints to determine
  your public IPv4, IPv6, and the exact IP address your DNS resolver is
  using. It checks if your public IP falls within a known datacenter
  range, giving you a hint if your VPN is actually routing traffic.
- **Probe Monitoring:** Switches a wireless adapter into monitor mode,
  captures Wi-Fi probe requests, and rotates the MAC address on the fly.
  (Note: Modern OS-level MAC randomization is generally preferred over
  this method.)
- **Crash-Safe State Management:** Saves backups to
  `~/.local/share/privcrab/state.json` (or `/var/lib/privcrab/` if run
  as root). State files are written atomically with mode `0600` and
  sensitive buffers are zeroized. If the state file is corrupted, it is
  safely moved aside as `.bak` rather than panicking or losing your
  original MAC/hostname.

---

## [~] Repo Deep Dive & Interactive Wiki

This repository is indexed by **DeepWiki**, which provides an auto-generated, interactive wiki for the codebase. You can ask questions in natural language and get answers grounded in the actual source code.

> **[Explore this repo on DeepWiki](https://deepwiki.com/tc4dy/privcrab)**

---

## Why Linux-First?

PrivCrab is built specifically for Linux. This is not a technical
limitation, but a deliberate design choice.

On Windows, even the most meticulously crafted privacy tool is
fundamentally compromised. The operating system itself is deeply
integrated with telemetry, background data collection, hardware-level
tracking, and cloud-tied user profiles. Running a network privacy tool
on Windows is akin to locking the front door while the entire back wall
is missing.

Linux gives you true kernel-level control. It allows PrivCrab to
directly interact with network interfaces via `ioctl` and `netlink`,
modify system resolvers without fighting a locked-down registry, and
operate with the absolute minimum required privileges rather than full
administrative access.

If you care about actual digital sovereignty, your network layer must
run on an OS you control. PrivCrab is designed for that reality.

---

## Installation

PrivCrab is written in Rust and requires `libpcap` for raw packet
capture (used in the `probe` module). Depending on your distribution,
you may need to install system dependencies before compiling.

### 1. Install System Dependencies

**Fedora / RHEL / CentOS**

``` bash
sudo dnf install libpcap-devel gcc
```

**Debian / Ubuntu / Kali**

``` bash
sudo apt update
sudo apt install libpcap-dev build-essential
```

**Arch Linux / Manjaro**

``` bash
sudo pacman -S libpcap base-devel
```

**Void Linux**

``` bash
sudo xbps-install -S libpcap-devel base-devel
```

**Alpine Linux**

``` bash
sudo apk add libpcap-dev build-base
```

**Gentoo**

``` bash
sudo emerge net-libs/libpcap sys-devel/gcc dev-vcs/git net-misc/curl
```

### 2. Quick Install Script (Build from Source)

The provided script handles dependency checks, Rust toolchain
installation (if missing), compilation, and capability assignment. It
recognises apt, dnf, pacman, zypper, xbps (Void), apk (Alpine) and
emerge (Gentoo).

``` bash
git clone https://github.com/tc4dy/privcrab.git
cd privcrab
chmod +x install.sh
sudo ./install.sh
```

**Note:** The installer will automatically run
`setcap cap_net_admin,cap_net_raw+ep` on the binary so you do not need
`sudo` for MAC/probe commands. DNS commands need `CAP_SYS_ADMIN`,
`CAP_NET_BIND_SERVICE` for the local forwarder on port 53, and write
access to `/etc/resolv.conf`; hostname commands need `CAP_SYS_ADMIN` and
write access to `/etc/hostname` and `/etc/hosts`. Run those with `sudo`
or grant the extra capabilities and file permissions yourself.

### 3. Pre-compiled Binaries

If you do not want to build from source or install the Rust toolchain,
you can download the pre-compiled binary directly from the [GitHub
Releases page](https://github.com/tc4dy/privcrab/releases).

Release assets are built statically for `x86_64-unknown-linux-musl` and
published with `privcrab.sha256`, a Sigstore signature/bundle
(`privcrab.sig`, `privcrab.bundle`) and an optional GPG `.asc`
signature. Verify the checksum before running:

``` bash
sha256sum -c privcrab.sha256
cosign verify-blob \
  --bundle privcrab.bundle \
  --signature privcrab.sig \
  --certificate-identity-regexp 'https://github.com/tc4dy/privcrab/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  privcrab
```

1.  **Download the binary:** Go to the Releases page and download the
    latest `privcrab` binary.

2.  **Make it executable:**

    ``` bash
    chmod +x privcrab
    ```

3.  **Run it:** You can test it immediately without root.

    ``` bash
    ./privcrab leak test
    ```

4.  **Optional — move to a system path:** To run it from anywhere, move
    it to `/usr/local/bin` and grant the necessary capabilities.

    ``` bash
    sudo mv privcrab /usr/local/bin/
    sudo setcap cap_net_admin,cap_net_raw+ep /usr/local/bin/privcrab
    ```

    You can now run `privcrab` from any directory.

### 4. Manual Build

If you have Rust 1.74+ installed and prefer to build manually:

``` bash
# Build the binary
cargo build --release --locked

# Install to /usr/local/bin
sudo cp target/release/privcrab /usr/local/bin/

# Grant capabilities (required for MAC and probe)
sudo setcap cap_net_admin,cap_net_raw+ep /usr/local/bin/privcrab
```

For a static musl build:

``` bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

------------------------------------------------------------------------

## Privilege Model

PrivCrab uses Linux Capabilities instead of running as a full root
daemon.

| Command                                       | Required Privilege             | Reason                                                                                     |
|-----------------------------------------------|--------------------------------|--------------------------------------------------------------------------------------------|
| `leak test`                                   | None                           | Only makes outbound HTTP/DNS requests.                                                     |
| `audit --offline`                             | None                           | Only reads `/proc/net/*`, `/etc/resolv.conf` and sysctl values.                            |
| `mac spoof` / `mac restore` / `mac rotate`    | `CAP_NET_ADMIN`                | Requires ioctl access to modify interface hardware addresses and firewall rules.           |
| `mac spoof --strict-killswitch` / `dns set --strict-killswitch` / `killswitch on\|off` | `CAP_NET_ADMIN` | Loads nftables or iptables rules.                                                          |
| `probe start` / `probe stop`                  | `CAP_NET_ADMIN`, `CAP_NET_RAW` | Requires raw sockets (`pcap`) and interface mode switching.                                |
| `dns set` / `dns restore`                     | `CAP_SYS_ADMIN`, `CAP_NET_BIND_SERVICE` | Writes `/etc/resolv.conf`, calls `resolvectl`, runs the local forwarder on port 53 and manages lock flags. |
| `hostname randomize` / `hostname restore`     | `CAP_SYS_ADMIN`                | Calls `sethostname` and writes `/etc/hostname` and `/etc/hosts`.                           |
| `ipv6` / `ttl` / `dhcp reset`                 | Root                           | Writes `/proc/sys`, `/etc/sysctl.d/99-privcrab.conf` and DHCP identity files.             |
| `service install` / `service remove`          | Root                           | Writes a systemd unit under `/etc/systemd/system`.                                         |
| `killswitch status`                           | None                           | Read-only check for an active ruleset.                                                     |

If you skip `setcap`, you must run all privileged commands with `sudo`.
`dns` commands check for `CAP_SYS_ADMIN` and still need permission to bind
port 53 (`CAP_NET_BIND_SERVICE` or root) plus write access to
`/etc/resolv.conf`. `hostname` commands check for `CAP_SYS_ADMIN` and still
need write access to `/etc/hostname` and `/etc/hosts` (run with `sudo` or
grant access via ACLs/file permissions). They drop effective and permitted
capabilities before exiting.

------------------------------------------------------------------------

## Usage [</>]

Running `privcrab` without arguments prints the help menu. Every command
follows a predictable structure.


<div align="center">

![COMMAND](https://img.shields.io/badge/COMMAND-3987FF?style=flat-square)
![SUCCESS](https://img.shields.io/badge/%5B%2B%5D-SUCCESS-36B878?style=flat-square)
![INFO](https://img.shields.io/badge/%5B%3F%5D-INFO-9B6BDE?style=flat-square)
![ACTION](https://img.shields.io/badge/%5B%3E%5D-ACTION-FF963B?style=flat-square)
![CODE](https://img.shields.io/badge/%5B%3C%2F%3E%5D-CLI-3987FF?style=flat-square)

</div>

> **Reading the output:** `[+]` indicates a successful action, `[-]` indicates an unavailable or negative result, and `[*]` marks an informational message. The exact meaning depends on the command output.

### Command Reference

| Command | Purpose |
|---|---|
| `privcrab leak test` | Check public IPv4, IPv6 reachability and externally visible DNS resolver. |
| `privcrab mac spoof --iface IFACE` | Spoof an interface MAC address. |
| `privcrab mac spoof --iface IFACE --strict-killswitch` | Spoof the MAC and install the strict outbound kill-switch. |
| `privcrab mac restore --iface IFACE` | Restore the saved MAC address. |
| `privcrab mac rotate --iface IFACE` | Rotate the MAC at jittered intervals (`--min-secs`, `--max-secs`, `--background`). |
| `privcrab mac list-interfaces` | Show available interfaces and their current MAC addresses. |
| `privcrab mac list-vendors` | Show vendor names accepted by `--vendor`. |
| `privcrab dns set --provider PROVIDER --protocol PROTOCOL` | Configure a supported encrypted DNS provider. |
| `privcrab dns set --provider PROVIDER --protocol PROTOCOL --strict-killswitch` | Apply DNS and install the strict outbound kill-switch. |
| `privcrab dns restore` | Stop the local forwarder, undo resolver changes and restore the previous configuration. |
| `privcrab dns test` | Resolve a test name through the current system resolver. |
| `privcrab hostname randomize` | Generate and apply a randomized hostname and sync `/etc/hosts`. |
| `privcrab hostname restore` | Restore the saved hostname and `/etc/hosts` backup. |
| `privcrab probe start --iface IFACE` | Start experimental probe monitoring. |
| `privcrab probe stop --iface IFACE` | Stop probe monitoring. |
| `privcrab probe status --iface IFACE` | Show the current mode of an interface. |
| `privcrab service install --iface IFACE` | Install a systemd service for MAC randomization at boot. |
| `privcrab service remove` | Remove the systemd service and restore the original MAC. |
| `privcrab ipv6 --disable\|--privacy\|--status` | Disable IPv6, enable RFC 4941 privacy addresses or show sysctl values. |
| `privcrab ttl --set N` | Set the default IPv4 TTL; omit `--set` to read the current value. |
| `privcrab killswitch on\|off\|status` | Install, remove or inspect the strict kill-switch ruleset. |
| `privcrab dhcp reset` | Clear DHCP DUID/lease identities and write a fresh random DUID. |
| `privcrab audit --offline` | Inspect sockets, routes, resolver config and sysctl values without external requests. |
| `privcrab status` | Show current hostname, pending backups, firewall state and configured nameservers. |
| `privcrab doctor` | Check capabilities, firewall and resolver tools, conflicting services and state path. |


![OUTPUT](https://img.shields.io/badge/OUTPUT-3987FF?style=flat-square)

### Example Output

**Checking for leaks**

``` text
$ privcrab leak test

──────────────────────────────────────────────
   privcrab
   Network privacy hardening toolkit
──────────────────────────────────────────────
   v0.1.4 | github.com/tc4dy

[+] ipv4: 93.88.156.41
[-] ipv6 not reachable
[*] dns resolver seen from outside: 195.123.245.19
[-] ipv4 address is not inside a known datacenter range
```

**Spoofing a MAC address**

``` text
$ sudo privcrab mac spoof --iface wlan0 --vendor Intel

──────────────────────────────────────────────
   privcrab
   Network privacy hardening toolkit
──────────────────────────────────────────────
   v0.1.4 | github.com/tc4dy

[+] wlan0 is now 3c:a9:f4:aa:bb:cc
[*] action completed
```

![LEAK TEST](https://img.shields.io/badge/01-LEAK%20TEST-FF963B?style=flat-square)

### 1. Leak Test

Check what the outside world sees before and after applying changes.

``` bash
privcrab leak test
```

Use `--full` to wait for every endpoint and print each individual
result. If IPv6 is not reachable, it prints a negative status. If your
IPv4 falls into a known datacenter range, it hints that you are behind a
VPN.

![MAC SPOOFING](https://img.shields.io/badge/02-MAC%20SPOOFING-3987FF?style=flat-square)

### 2. MAC Spoofing

Spoof the hardware address. By default, generates a random locally
administered address.

``` bash
sudo privcrab mac spoof --iface wlan0
```

Use a specific vendor prefix or an exact MAC address:

``` bash
sudo privcrab mac spoof --iface wlan0 --vendor Intel
sudo privcrab mac spoof --iface wlan0 --mac 02:aa:bb:cc:dd:ee
```

Add `--strict-killswitch` to drop all outbound traffic except loopback
and VPN/Tor interfaces right after the address changes. Remove the rule
later with `privcrab killswitch off`.

Rotate the address automatically at randomized intervals:

``` bash
sudo privcrab mac rotate --iface wlan0 --min-secs 600 --max-secs 1800
sudo privcrab mac rotate --iface wlan0 --background
```

Each rotation arms the transient leak guard and refreshes the DHCP
client identity. A successful spoof clears `/var/lib/dhcpcd*/duid*`,
NetworkManager/dhclient lease caches and writes a new random DUID; set
`PRIVCRAB_NO_HOOKS=1` to skip this for a single run.

Restore the original MAC from the saved state:

``` bash
sudo privcrab mac restore --iface wlan0
```

![OPTIONS](https://img.shields.io/badge/OPTIONS-9B6BDE?style=flat-square)

#### MAC Options

| Flag                  | Description                                                                                                    |
|-----------------------|----------------------------------------------------------------------------------------------------------------|
| `--iface IFACE`       | Interface to modify (e.g., `wlan0`, `enp3s0`). Omit it to pick from a menu.                                    |
| `--vendor VENDOR`     | Use a prefix from a known vendor. Run `privcrab mac list-vendors` to see supported names.                      |
| `--mac MAC`           | Set an exact MAC address (e.g., `02:aa:bb:cc:dd:ee`). Must be unicast and non-zero.                            |
| `--strict-killswitch` | Install a persistent output drop rule allowing only `lo`, `wg*`, `tun*`, `tailscale*` and `proton*` interfaces. |

#### Rotation Options

| Flag             | Description                                                                            |
|------------------|----------------------------------------------------------------------------------------|
| `--iface IFACE`  | Interface to rotate (prompts if omitted).                                              |
| `--min-secs N`   | Minimum seconds between rotations (default 600).                                       |
| `--max-secs N`   | Upper bound in seconds between rotations (default 1800).                               |
| `--background`   | Detach and keep rotating after the command exits.                                      |
| `--stop`         | Stop a running rotation after waiting for the process to exit.                         |
| `--status`       | Show whether rotation is running, with its pid and interface.                          |

![DNS PRIVACY](https://img.shields.io/badge/03-DNS%20PRIVACY-36B878?style=flat-square)

### 3. DNS Over HTTPS / TLS

Verify and switch the system resolver to a privacy-focused provider.

``` bash
sudo privcrab dns set --provider cloudflare --protocol dot
```

When `/etc/resolv.conf` is a plain file or managed by something other
than `systemd-resolved`, both DoH and DoT run through an embedded local
forwarder on `127.0.0.1:53`: the binary re-executes itself as
`privcrab dns proxy`, points `/etc/resolv.conf` at loopback and locks
the file with `chattr +i`. On systems running `systemd-resolved`, DoH
uses the same forwarder through `resolvectl dns <iface> 127.0.0.1`,
while DoT uses resolved's native DNS-over-TLS. A transient
nftables/iptables guard covers the change, and any validation failure
rolls the configuration back automatically.

Add `--strict-killswitch` to install the persistent outbound drop rule
after the resolver is applied:

``` bash
sudo privcrab dns set --provider quad9 --protocol doh --strict-killswitch
```

![OPTIONS](https://img.shields.io/badge/OPTIONS-9B6BDE?style=flat-square)

#### DNS Options

| Flag                  | Description                                                                                                    |
|-----------------------|----------------------------------------------------------------------------------------------------------------|
| `--provider`          | `cloudflare`, `quad9`, `nextdns`, or `custom`.                                                                 |
| `--protocol`          | `doh` or `dot`, both kept encrypted end to end.                                                                |
| `--doh-url`           | Custom DoH endpoint URL, for example `https://dns.example/dns-query`.                                          |
| `--doh-port`          | Custom DoH port (default 443).                                                                                 |
| `--dot-host`          | Custom DoT hostname used for certificate verification.                                                         |
| `--dot-port`          | Custom DoT port (default 853).                                                                                 |
| `--ip`                | Comma separated provider IP addresses for a custom provider.                                                   |
| `--strict-killswitch` | Install a persistent output drop rule allowing only `lo`, `wg*`, `tun*`, `tailscale*` and `proton*` interfaces. |

For a private resolver, pass the endpoint details together:

``` bash
sudo privcrab dns set --provider custom --protocol doh \
  --doh-url https://dns.example/dns-query --dot-host dns.example --ip 192.0.2.53
```

Restore the previous resolver configuration. This stops the local
forwarder, removes the immutable lock and writes back the saved
`/etc/resolv.conf` (or reverts `resolvectl` on systemd-resolved):

``` bash
sudo privcrab dns restore
```

Test if the current resolver is answering correctly:

``` bash
privcrab dns test
```

![HOSTNAME](https://img.shields.io/badge/04-HOSTNAME-9B6BDE?style=flat-square)

### 4. Hostname Randomization

Generate a random hostname and apply it to the kernel,
`/etc/hostname` and the `127.0.1.1` line in `/etc/hosts`. The original
`/etc/hosts` file is stored in the state file for restoration.

``` bash
sudo privcrab hostname randomize
```

Restore the original hostname and `/etc/hosts` backup:

``` bash
sudo privcrab hostname restore
```

Restart services that cache the hostname (such as `avahi-daemon`) if
they are running; PrivCrab prints a notice when it detects `avahi`.

![PROBE MONITORING](https://img.shields.io/badge/05-PROBE%20MONITORING-FF963B?style=flat-square)

### 5. Probe Monitoring (Experimental)

Enter monitor mode on a wireless interface and rotate the MAC address
whenever a probe request is captured. This is useful for testing how
often your device is broadcasting its presence.

``` bash
sudo privcrab probe start --iface wlan0
```

Stop monitoring and restore the original MAC address:

``` bash
sudo privcrab probe stop --iface wlan0
```

Check the current mode of an interface:

``` bash
privcrab probe status --iface wlan0
```

------------------------------------------------------------------------

## Additional Hardening Modules

| Command | Purpose |
|---|---|
| `privcrab ipv6 --disable` | Turn IPv6 off on all interfaces (persisted in `/etc/sysctl.d/99-privcrab.conf`). |
| `privcrab ipv6 --privacy` | Force RFC 4941 temporary addresses (`use_tempaddr=2`). |
| `privcrab ipv6 --status` | Show current IPv6 sysctl values. |
| `privcrab ttl --set 128` | Change the default IPv4 TTL to blur passive OS fingerprinting. |
| `privcrab ttl` | Print the current default IPv4 TTL. |
| `privcrab killswitch on` | Install the strict outbound drop rule immediately. Accepts `--allow-iface IFACE` and `--allow-lan`. |
| `privcrab killswitch status\|off` | Inspect or remove the strict ruleset installed by `--strict-killswitch`. |
| `privcrab dhcp reset` | Clear DUID/lease identities and write a fresh random DUID. |
| `privcrab audit --offline` | Read `/proc/net/*`, routes and resolver state without sending packets. |
| `privcrab mac rotate --iface wlan0` | Rotate MAC at randomized intervals (`--min-secs`, `--max-secs`, `--background`). |

- `mac spoof` and `dns set` arm a transient nftables (or iptables) leak guard while the interface or resolver is reconfigured; `mac rotate` arms the same guard on every rotation.
- `mac spoof --strict-killswitch` and `dns set --strict-killswitch` install a persistent output drop rule that only allows `lo`, `wg*`, `tun*`, `tailscale*` and `proton*` interfaces. Remove it with `privcrab killswitch off`. `killswitch on` also accepts repeatable `--allow-iface IFACE` overrides and `--allow-lan` to let private LAN ranges through (IPv4 and IPv6 on nftables, IPv4 on the iptables fallback).
- Without `systemd-resolved`, both DoH and DoT run through an embedded local forwarder on 127.0.0.1:53: the binary re-executes itself as `dns proxy`, points `/etc/resolv.conf` at loopback and locks the file with `chattr +i`. With `systemd-resolved`, DoH uses the same forwarder via `resolvectl dns <iface> 127.0.0.1`, while DoT uses resolved's native DNS-over-TLS. `dns restore` stops the proxy, unlocks and rewrites the saved configuration and reverts resolvectl.
- A successful MAC spoof clears `/var/lib/dhcpcd*/duid`, NetworkManager/dhclient lease caches and writes a new DUID-UUID. Set `PRIVCRAB_NO_HOOKS=1` to skip this.
- `hostname randomize` rewrites the `127.0.1.1` line in `/etc/hosts` and keeps the original file in state; `hostname restore` puts it back.
- State is written atomically with mode `0600` and in-memory JSON/DNS backup buffers are zeroized before returning; the local proxy validates `/proc/<pid>/cmdline` before sending a signal. `PRIVCRAB_STATE` and `PRIVCRAB_RESOLV` override the state and `resolv.conf` paths for isolated testing.
- Hooks and service templates for NetworkManager, dhcpcd, systemd, resume, runit and OpenRC live in `contrib/` (see `contrib/readme.md`). The systemd unit can also be installed with `privcrab service install --iface wlan0`.
- `install.sh` supports apt, dnf, pacman, zypper, xbps (Void), apk (Alpine) and emerge (Gentoo). CI runs `cargo check`, strict clippy and the test suite on ubuntu with `libpcap-dev`; the namespace integration tests run when root is available.

Privilege notes: `dns set/restore` need `CAP_SYS_ADMIN` (or root), `CAP_NET_BIND_SERVICE` for the local forwarder on port 53 and write access to `/etc/resolv.conf`; `hostname randomize/restore` need `CAP_SYS_ADMIN` and write access to `/etc/hostname` and `/etc/hosts`. Both drop effective and permitted capabilities before exiting. MAC, kill-switch and rotation commands need `CAP_NET_ADMIN`; `probe start` also needs `CAP_NET_RAW`. `ipv6`, `ttl`, `dhcp reset` and `service` commands need root; `audit --offline` needs no privileges.

-----------------------------------------------------------------------

![PRIVACY](https://img.shields.io/badge/PRIVACY-3987FF?style=flat-square)

## Privacy Notes

> **MAC Randomization:** Changing your MAC address may temporarily
> disconnect your Wi-Fi. Modern systems (NetworkManager, Windows)
> already randomize MACs on scan by default. PrivCrab is useful when you
> need a specific vendor OUI or a persistent change.

> **DNS Encryption:** `/etc/resolv.conf` alone cannot carry DoH or DoT.
> PrivCrab therefore launches a local encrypted forwarder on
> 127.0.0.1:53, points the resolver at it and locks the file with
> `chattr +i`. On systems running `systemd-resolved`, DoT can also be
> applied through `resolvectl` directly.

> **Hostname Limits:** Changing the hostname rewrites the `127.0.1.1`
> entry in `/etc/hosts` and stores the original file for
> `hostname restore`. Services that cache the hostname (such as
> `avahi-daemon`) may still need a restart.

> **Kill-Switch:** `--strict-killswitch` and `privcrab killswitch on`
> drop all outbound traffic except loopback and detected `wg*`, `tun*`,
> `tailscale*` or `proton*` interfaces. If no tunnel interface exists,
> outbound traffic is blocked until you run `privcrab killswitch off`.
> This is intentional for leak protection, not a firewall replacement.

> **DHCP Identity:** A successful MAC spoof removes saved DUID and lease
> files and writes a fresh random DUID. Set `PRIVCRAB_NO_HOOKS=1` if you
> manage DHCP identities yourself.

> **Probe Mode:** Monitoring probe requests is experimental and may not
> work on all Wi-Fi adapters. It is often more effective to enable
> native OS-level MAC randomization.

> **State Safety:** PrivCrab saves backups in
> `~/.local/share/privcrab/state.json`. If run as root, it uses
> `/var/lib/privcrab/state.json`. State files are written atomically
> with mode `0600` and sensitive buffers are zeroized; if a state file
> is corrupted, it is renamed to `.bak` to prevent data loss.

-----------------------------------------------------------------------

## Changelog

### v0.1.4

**added**

- kill-switch: `mac spoof` and `dns set` now arm a transient nftables (or iptables) guard while changes are applied. `--strict-killswitch` installs a persistent outbound drop rule that only allows `lo`, `wg*`, `tun*`, `tailscale*` and `proton*` interfaces. managed with `privcrab killswitch on|off|status`.
- dhcp identity reset: `mac spoof` clears `/var/lib/dhcpcd*/duid`, NetworkManager and dhclient lease caches and writes a fresh random DUID. also available as `privcrab dhcp reset`; skip automatically with `PRIVCRAB_NO_HOOKS=1`.
- ipv6 and ttl controls: added `privcrab ipv6 --disable|--privacy|--status` and `privcrab ttl --set N`, persisted in `/etc/sysctl.d/99-privcrab.conf`.
- embedded dns forwarder: doh and dot now work without `systemd-resolved`. the binary re-executes itself as a local 127.0.0.1:53 hickory forwarder, points `/etc/resolv.conf` at loopback and locks it with `chattr +i`. on `systemd-resolved` systems doh uses the same forwarder through `resolvectl`, while dot uses native DNS-over-TLS.
- jittered mac rotation: added `privcrab mac rotate` with randomized intervals between `--min-secs` and `--max-secs`, plus `--background` detached mode. rotation also arms the leak guard.
- `/etc/hosts` sync: `hostname randomize` now rewrites the `127.0.1.1` line in `/etc/hosts` and `hostname restore` puts the original file back.
- killswitch allowlist: `killswitch on` can add extra interfaces with repeatable `--allow-iface` and allow private LAN ranges with `--allow-lan` (IPv4 and IPv6 on nftables, IPv4 on the iptables fallback).
- mac rotation lifecycle: rotation now claims a pid file next to the state file, refuses a second instance, removes it on exit, and supports `mac rotate --status` and `--stop` with sigterm to sigkill escalation.
- custom dns provider: `dns set` and `dns proxy` accept `--provider custom` together with `--doh-url`, `--doh-port`, `--dot-host`, `--dot-port` and `--ip`, and the local forwarder child receives the same endpoint details.
- doctor command: added `privcrab doctor` with optional `--json` to report required capabilities, firewall and resolver tools, conflicting managers, avahi and the active state path.
- json output: `status`, `audit` and `leak test` accept `--json` and skip the banner for machine readable output.
- status command: added `privcrab status` to show the current hostname, pending mac, hostname, hosts and dns backups, firewall guard state and configured nameservers in one view.
- offline audit: listening sockets now resolve to their owning process name and pid when `/proc` allows it.
- offline audit: added `privcrab audit --offline` to inspect `/proc/net` sockets, routes, `/etc/resolv.conf` and sysctl values without sending packets.
- lifecycle hooks: added NetworkManager dispatcher, dhcpcd hook, systemd resume and rotation units, runit and OpenRC service templates under `contrib/`.
- distro support: `install.sh` now handles xbps (Void), apk (Alpine) and emerge (Gentoo) in addition to apt, dnf, pacman and zypper, mapping each tool to the right package names.
- ci: the workflow runs `cargo check`, strict clippy and the test suite on ubuntu with `libpcap-dev` installed.

**changed**

- privilege model: `dns set/restore` and `hostname randomize/restore` now require `CAP_SYS_ADMIN` instead of plain root and drop effective and permitted capabilities after finishing. mac, kill-switch and rotation commands require `CAP_NET_ADMIN`; ipv6, ttl, dhcp and service commands require root.
- randomness: mac and hostname generation moved from `thread_rng` to `OsRng`.
- state handling: `state.json` is written atomically with mode `0600`, sensitive json and dns backup buffers are zeroized, and `PRIVCRAB_STATE` / `PRIVCRAB_RESOLV` override paths for isolated tests. proxy pid handling validates `/proc/<pid>/cmdline` before signalling.
- verification: local dns forwarder now answers tcp queries in addition to udp, so clients retrying over tcp no longer get dropped.
- dns proxy: upstream requests now enable edns0 and replies keep the opt record and checking disabled flag, with badvers returned for unsupported edns versions.
- validation: service install rejects invalid interface names before touching `/etc`, and `mac rotate` validates its interval options.
- dependencies: added `hickory-proto` and `caps`. bumped version to 0.1.4.
- ci: added strict clippy and tests to the workflow, with the namespace integration tests skipping when root is not available.
- tests: added hardening tests and namespace tests for mac roundtrip, dns rollback, audit and corrupt state handling.

**fixed**

- dns fallback: removed the silent plaintext fallback for doh on `systemd-resolved` setups and the plaintext dot path on non-resolved systems; encrypted protocols now stay encrypted end to end.
- resolv.conf handling: restore now unlocks immutable files before rewriting, handles symlinked `resolv.conf` in place, and rollback stops the local forwarder and clears saved state on failure.
- service install: no longer leaves a half-written systemd unit behind when `daemon-reload` or enable fails.
- probe stop: `probe start` now leaves monitor mode and restores the saved mac on ctrl-c as well as on capture errors.
- service install: the systemd unit now points at the current executable path instead of hardcoding `/usr/local/bin/privcrab`.
- killswitch: `killswitch status` now reports a leftover transient leak guard and `killswitch off` clears it along with the strict ruleset.
- firewall cleanup: iptables chains are now removed idempotently with hook checks and strict error reporting, and stale chains are cleared before a new ruleset is installed.
- resolv.conf writes: in-place updates keep the existing file mode instead of forcing 0644.
- hosts sync: duplicate `127.0.1.1` entries are dropped instead of keeping stale hostnames behind after randomization.
- sysctl apply: partial failures now restore the previously read values instead of leaving some keys changed without persistence.
- sysctl keys: key validation now rejects empty segments and stray characters instead of accepting doubled or leading dots.
- oui parsing: vendor prefixes now require two hex digits per octet instead of accepting single-digit parts.
- state locking: state saves and updates are now serialized with an exclusive flock so concurrent privcrab processes cannot overwrite each other's backups.
- state path: root invocations through sudo now share the calling user's state file and chown it back, so mac and dns backups no longer split between user and root paths. root-created system state is still checked as a fallback when restoring.
- dns verification: system lookups now read the configured resolv path, so `PRIVCRAB_RESOLV` is honored during validation and rollback instead of only reading `/etc/resolv.conf`.
- stopped dns forwarder: shutdown now waits for the process to exit, escalates to sigkill and keeps the pid file if it still refuses to die.
- dhcp reset: every existing dhcpcd directory now receives the same freshly generated duid instead of a different one per directory.
- dns capabilities: the local forwarder runs without a root check and keeps its pid file next to the state file, so `dns set` works with `CAP_SYS_ADMIN`, `CAP_NET_BIND_SERVICE` and file write access instead of full root.
- mac restore: asking to restore a different interface than the saved one now reports the pending backup instead of claiming no state exists.
- mac guard: a failed spoof now leaves the interface guard armed so it retries restoring the link state, and the backup is only released when the address is unchanged.
- service remove: restoring the mac address now actually runs when the unit is removed.
- dns mode switch: switching between doh and dot on `systemd-resolved` keeps the saved proxy flag accurate and stops the local forwarder when moving to native dot.
- tests: added unit tests for the local proxy tcp roundtrip, edns handling, pid placement and file mode preservation alongside the existing integration tests.
- clippy and tests: fixed unused imports and updated the version test for 0.1.4.
