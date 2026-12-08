# Wharf · User Manual

> An OpenWrt control panel built for a whole household and several admins. You can see what is happening on your network and look after every port without knowing iptables.

Applies to: 0.17 and later · Systems: OpenWrt 22.03+ / iStoreOS (x86_64, aarch64, arm) · [中文版](MANUAL.md)

> The panel's interface is currently in Simplified Chinese. This manual gives the Chinese labels in parentheses where it helps you find things, for example *Settings (系统设置)*.

---

## Contents

1. [What Wharf is](#1-what-wharf-is)
2. [Feature overview](#2-feature-overview)
3. [How it works](#3-how-it-works)
4. [Installation and first use](#4-installation-and-first-use)
5. [Optional components](#5-optional-components)
6. [Features in detail](#6-features-in-detail)
7. [Multiple admins and permissions](#7-multiple-admins-and-permissions)
8. [Security design](#8-security-design)
9. [What Wharf changes on your router](#9-what-wharf-changes-on-your-router)
10. [Data and privacy](#10-data-and-privacy)
11. [Command line and the LuCI page](#11-command-line-and-the-luci-page)
12. [FAQ](#12-faq)
13. [Development and building](#13-development-and-building)
14. [Third-party data and licences](#14-third-party-data-and-licences)

---

## 1. What Wharf is

OpenWrt is powerful, but LuCI is built for one person who knows networking:

- **Hard to read.** Devices appear as a MAC and an IP, traffic is only a total, and finding out what one device is talking to is close to impossible.
- **Hard to share.** To let a friend manage one port range you have to give them the root password, which lets them change everything.
- **Hard to trace.** Nothing records who changed a firewall rule, when, or what it was before.
- **Troubleshooting means the command line.** When the network is slow you SSH in, run mtr, tcpdump and dig, and interpret the output yourself.

Wharf turns this into a panel that family members can read, that admins can safely delegate, and that produces evidence when something breaks.

**Design principles**

| Principle | In practice |
|---|---|
| Native OpenWrt only | Port forwards are standard `firewall` redirects, source restrictions use `ipset`, and DNS statistics come from dnsmasq's own query log. After uninstalling Wharf your rules are still ordinary OpenWrt configuration and still visible in LuCI. |
| No kernel changes, no surprise outages | Changes are applied with `reload`. Wharf restarts an interface only when you ask, and network / firewall changes roll back unless confirmed. |
| Admins are isolated | Scoped admins only see and change what they created. Sensitive actions can require super-admin approval. |
| Everything is traceable | Every change is audited: who, when, from which IP, old value and new value. Restorable changes can be undone with one click. |
| Data stays at home | The IP database and content rules are local, and no cloud service is required. NextDNS, Proxmox and the update check are optional. |
| Plain language | A device is "Dad's iPhone", not `5e:3a:…`. Traffic is "YouTube / TikTok", not a list of IPs. Diagnostic tools give you a conclusion, not just raw output. |

---

## 2. Feature overview

| Area | Main features |
|---|---|
| **Dashboard / big screen** | Live WAN speed, busiest devices, today's traffic by category, recent events (new device, left / came back, WAN down, denied access, approvals); `/screen` big-screen mode |
| **Simple mode** | A device wall for family members (who is online, what they watch, where the data goes) with no switches |
| **Network** | WAN status, latency and loss (every 10 s), availability strip, outage log, speed tests (Cloudflare / Speedtest.net) |
| **Devices** | Brand, type, OS and Proxmox VM name detection; aliases and notes; online / away / back history; static leases |
| **Device profile** | Per-device live speed, traffic trend, weekly heatmap, services / companies / countries, DNS requests, connection targets (unknown targets can be probed) |
| **Traffic** | Device ranking, household breakdown by category, service and company, traffic over time |
| **World map** | Animated flow lines from home to countries and cities (Pacific-centred), 24 h / 7 d / 30 d |
| **DNS & NextDNS** | Query trend, block reasons, top blocked / queried domains, per-device view, resolved countries, recent queries |
| **Port forwarding** | Source restriction by country or IP range, deny list, per-admin port ranges, conflict checks with free-port suggestions, multi-WAN binding, **usage and connection analytics** (service fingerprint, who connected, scan / brute-force verdicts, live connections) |
| **Proxy extension** | Official Xray installed online (version of your choice): VLESS / REALITY / XTLS Vision / XHTTP / Trojan / VMess / Shadowsocks 2022 / Hysteria 2; nodes tied into the firewall, shared 443 routed by name, automatic certificates; per-user traffic limits, expiry, simultaneous-IP limits, subscriptions and QR codes; live big screen and access records |
| **Dynamic DNS** | Cloudflare, Alibaba Cloud, DNSPod, GoDaddy, Porkbun, Namecheap, DuckDNS, DynDNS protocol, custom URL; any subdomain depth, IPv4 / IPv6, multi-WAN; update on change and / or on a timer |
| **Device controls** | One-click block, allow / deny lists by service or domain, schedules, block access to router ports, force router DNS, keep connectivity checks working while blocked |
| **Network tools** | Route trace (map + per-hop ASN), TCP ping, DNS comparison, HTTP timing, browser / iperf3 LAN speed tests, **scheduled monitors with alerts**, LAN scan, **packet capture with automatic analysis**, Wake-on-LAN, UPnP, local DNS records |
| **System** | CPU / memory / disk / temperature, plugin services, system log, reboot and scheduled reboot, backup and restore, **dependency manager** |
| **Multiple admins** | Users and permissions (12 fine-grained permissions), quotas, port-range grants, approvals, my requests, audit log with one-click restore |
| **Security** | Panel access control (LAN by device, internet by country, IP allow / deny, browser time-zone check), visitor log (ASN, ISP, proxy hints), local CA certificate, login rate limiting |
| **Alerts** | ServerChan and Telegram: new device, internet down / back, device left / came back, traffic spike, denied access, pending approval, monitor down / recovered; quiet hours |
| **Other** | First-login wizard, custom panel name, installable PWA, phone layout, dark mode, ⌘K search, online updates |

---

## 3. How it works

```
 Browser / phone ──HTTPS──▶ owp-panel  (panel: Go + SQLite + embedded web UI)
                                │  HMAC-signed HTTP API (127.0.0.1:7071)
                                ▼
                         owp-agent  (router agent: uci, firewall, conntrack, dnsmasq log)
                                │
                                ▼
                         OpenWrt  (firewall, ipset, dnsmasq, conntrack, opkg …)
```

- **owp-agent** runs on the router and is the only component that touches the system.
  - Every request must carry an HMAC signature. By default it listens only on `127.0.0.1:7071`.
  - It reads the connection table every 10 seconds and follows the dnsmasq query log, then aggregates traffic per device × destination × port into one-minute records.
- **owp-panel** is the backend and web UI.
  - It handles login, permissions, audit, approvals, storage (SQLite), IP geolocation and content recognition.
  - It turns changes to the router into agent calls. It listens on port `7080` (HTTPS) by default.
- **LuCI page** (*Services → Wharf 码头*): switch the agent and the panel on or off, see the panel address, reset the super-admin password, reset access control.
- **Deployment**
  - **Local mode** (default): agent and panel both run on the router.
  - **VPS mode**: the router runs only the agent, with HTTPS and a source allow-list. The panel runs on your VPS and pins the agent's certificate fingerprint.

**Storage:** the panel database and certificates live in uci `owp.main.data_dir` (default `/etc/owp`; a data partition such as `/mnt/data/owp` is recommended). Captures are kept in RAM under `/tmp/owp-pcap`.

---

## 4. Installation and first use

### 4.1 Requirements

- OpenWrt 22.03 or later. fw3 / iptables is fully tested; fw4 / nftables systems are not yet tested on hardware (the proxy extension's shared port has an nftables implementation).
- At least 512 MB of RAM is recommended. The panel database is capped at 1 GB by default, so put it on a partition with enough space.
- Architectures: x86_64, aarch64, arm (cortex-a7). MIPS is not supported: the embedded SQLite has no 32-bit MIPS port, and these routers rarely have the memory.

### 4.2 Installing

```sh
# after copying the package to the router
opkg install luci-app-wharf_<version>_<arch>.ipk
```

The services start automatically. *LuCI → Services → Wharf 码头* shows the panel address (default `https://<router-ip>:7080`).

**Initial password:** on first start a random password is generated for the super admin `admin`. Use *Reset super admin password* on the LuCI page to get a new one, then change it right away from the user menu (*修改密码*).

**Upgrading:** use the online update in *Settings → Version & updates* (see 6.14), or install a newer ipk by hand. Configuration, data and rules are kept. Do not use `opkg install --force-reinstall`, because reinstalling triggers the uninstall clean-up.

### 4.3 "Your connection is not private"

The panel uses its own **local certificate authority**. It can only sign for LAN addresses and local names such as `.lan`, so it cannot impersonate a public website. Install it once per device and the warning goes away:

1. On the login page, click *浏览器提示不安全？安装面板证书* → *下载证书* (download certificate).
2. Then, depending on the device:
   - **iPhone / iPad:** Settings → *Profile Downloaded* → Install. Then go to Settings → General → About → Certificate Trust Settings and switch it on.
   - **Android:** Settings → Security → Encryption & credentials → Install a certificate → CA certificate.
   - **Mac:** double-click to add it to Keychain and set it to *Always Trust*.
   - **Windows:** double-click → Install Certificate → place it in *Trusted Root Certification Authorities*.

After that, Wharf added to the iPhone home screen opens like an app. Typing an `http://` address redirects to `https://` automatically.

### 4.4 Signing in with a passkey

Passkeys let you sign in with Face ID, a fingerprint or a security key instead of the password (the password keeps working). Browsers only allow passkeys on a **domain name** with a **trusted certificate**, so:

1. Open the panel by name: the local name `https://wharf.lan:7080` (answered by the router; `lan` is your dnsmasq domain), or the public name set under *Settings → Panel names*. Opened by IP address, the login page links to the right address.
2. On the local name, install the panel certificate once per device (see 4.3); on a public name the certificate comes from Let's Encrypt and nothing needs installing.
3. Signed in, open *账号安全* (account security) in the top-right menu and add a passkey. Add one per device or password manager (iCloud Keychain, Google Password Manager, 1Password …); remove them at any time.
4. Next time choose *用 Passkey 登录* on the login page; no username needed.

A passkey belongs to the name it was added on. Passkey sign-ins go through the same rate limit and access control as passwords and are audited (*登录（Passkey）*).

**Choose how you sign in** (*账号安全 → 登录方式*, also offered in the first-login wizard; set per user):

| Mode | What signing in takes | Suits |
|---|---|---|
| Password or passkey (default) | either one | a panel used only at home |
| Password + passkey | the password, then the passkey; neither alone gets in | two-step verification |
| Passkey only | a passkey; even the right password does not open the account | a panel on the internet, where strangers try passwords |

The login page always shows both the username and password form and the passkey button, so nobody can tell which account uses which mode: a passkey-only account given its correct password answers exactly as for a wrong one.

- Choosing one of the last two creates a passkey on the spot if you have none. That is not possible when the panel was opened by IP address; the page links to the right address.
- A passkey belongs to its name: with a passkey on `wharf.lan` only, you cannot sign in from a public name, and the page warns which names are missing. Add one on each name you use, and on two devices or in a password manager that syncs.
- Moving to a stricter mode signs the account out on other devices.
- An account already in one of the last two modes confirms it is you (passkey or password) before changing the mode or adding or removing a passkey. The last passkey cannot be removed until the mode is back to *password or passkey*.

**Locked out?** An admin: ask the super admin to reset your password, which also restores *password or passkey*. The super admin: reset the super admin password in the LuCI page (or run `owp-panel reset-super`), which does the same. If every name holding an account's passkeys is removed, that account can use its password again automatically.

### 4.5 First-login wizard

Every user sees a 6–7 step wizard on first login. Any step can be skipped:

1. **Welcome:** what Wharf does.
2. **Your name:** your display name. The super admin can also name the panel; the name appears on the login page, the sidebar, the browser tab and the home-screen icon.
3. **How you will sign in:** password or passkey, password + passkey, or passkey only. See 4.4.
4. **Tour:** only the features you have permission for.
5. **Pick a look:** simple mode for family or pro mode for tinkerers. You can switch any time at the top right.
6. **Check components** (super admin only): lists missing optional packages and installs them in one click. See section 5.
7. **Ready:** suggested next steps for the super admin (change password, set up alerts, restrict internet access to the panel, create accounts for family).

You can reopen it later from the user menu → *使用向导*.

---

## 5. Optional components

Some features build on official OpenWrt packages. **None of them is a hard dependency.** Wharf installs and runs without them, and a feature that needs a missing package says so at the top of its page.

| Component | Package | Level | Used for | If missing |
|---|---|---|---|---|
| conntrack tools | `conntrack` | core | traffic stats, device profiles, world map, port-forward usage | no traffic breakdown at all |
| Connection byte accounting | kernel switch `net.netfilter.nf_conntrack_acct` | core | byte counts per connection | connection counts but no sizes |
| ipset | `ipset` | core | forward source restrictions, device controls, live speeds | these features are unavailable |
| ip (full) | `ip-full` | recommended | online / away detection | busybox `ip` works with less detail |
| tcpdump | `tcpdump` | recommended | packet capture and analysis | capture page unavailable |
| mtr (JSON) | `mtr-json` | recommended | route trace | route trace unavailable |
| iperf3 | `iperf3` | recommended | iperf3 speed tests | the browser speed test still works |
| dig | `bind-dig` | recommended | DNS comparison | DNS comparison unavailable |
| curl | `curl` | recommended | HTTP timing test | HTTP test unavailable |
| etherwake | `etherwake` | optional | Wake-on-LAN | WOL unavailable |
| UPnP daemon | `miniupnpd-iptables` / `miniupnpd-nftables` | optional | UPnP management | UPnP page unavailable (it is a security risk, so only install it if you need it) |

DNS statistics use dnsmasq's **built-in** query log (`logqueries`), so you don't need dnsmasq-full, SmartDNS or AdGuard Home. If you use NextDNS, you can optionally add an API key in Settings to see full block reasons.

### How install and uninstall work

- **One click:** in the wizard or *System → Dependencies (依赖组件)*, tick the missing components and click Install.
  - The panel runs `opkg update` if needed, then `opkg install`, and shows the log live.
  - Only the super admin can do this, and every run is audited.
- **No bundling:** these are ordinary official packages installed system-wide, so other software can use them too. Wharf neither ships them inside its own package nor changes their configuration.
- **Removed together with Wharf:** packages installed through the panel are recorded in `/etc/wharf-deps.list`. When Wharf is uninstalled, the removal script waits for opkg to finish and then removes them, together with any libraries that were pulled in only for them (`--autoremove`).
- **Your existing packages are left alone:** packages you already had are never recorded or removed. If something else has come to depend on a package the panel installed, it is kept and the reason is written to the system log.
- You can also remove a single component marked *installed by the panel* from *System → Dependencies*.

---

## 6. Features in detail

### 6.1 Simple mode and pro mode

Switch at the top right; the browser remembers your choice.

- **Simple mode:** for family members. A device wall plus device details: who is online, how fast they're using the network, what the household mostly accessed in the last 24 hours, and where the data went. There are no switches, so nothing can be changed by accident.
- **Pro mode:** everything.

### 6.2 Dashboard and big screen

- **Live WAN traffic:** refreshed every 2 seconds, covering the last 5 minutes.
- **Busiest devices:** sorted by current speed.
- **Today's traffic:** a donut by category or service.
- **Recent events:**
  - new devices
  - devices that left or came back (with how long they were away)
  - internet down / back, and single WAN lines down / back
  - filters by type, and *more* shows up to 200 events of the last 7 days
- **Device status:** in the device list, *online* means the router can reach it right now; *not responding* means it just went quiet (common for a dozing phone) and has not left yet; *left* means it has not been seen for the set time (10 minutes by default), which records a departure, and its return records an arrival.
  - schedules taking effect
  - denied panel access
  - approvals
- **Big screen:** `/screen`, designed to stay on a wall display. It includes the world map.

### 6.3 Network

- **Latency and loss:** the router measures latency and loss to the ISP gateway and a few public targets every 10 seconds. The results are drawn as latency curves and an availability strip (green = fine, yellow = loss, red = down).
- **Outage log:** every WAN disconnect and reconnect.
- **Speed test:**
  - Run from the router (Cloudflare or Speedtest.net).
  - Takes about 20–30 seconds and briefly saturates the line.
  - Limited to once per minute per user. All results are kept.

### 6.4 Devices

- **Automatic recognition:** brand, type (phone, computer, TV, camera, NAS, printer, console, VM …), system and model. Signals, strongest first:
  - the type you set; the DHCP hostname;
  - **what the device says about itself:** every 10 minutes the panel asks online devices over Bonjour (mDNS) and UPnP; Apple devices give their name and model (`MacBookAir10,1`, `AppleTV14,1`), TVs, printers and consoles their model and name; an Apple TV or HomePod answers for sleeping iPhones;
  - **DHCP fingerprint:** the parameters a device asks for when it gets an address, and its vendor class (iPhone, Android, Windows and Mac differ; Android also gives its version);
  - the MAC vendor (offline OUI database) and the platforms it talks to (Apple, Google, Microsoft, Huawei, Samsung, Xiaomi, OPPO, vivo).

  Private (randomised) MACs have no vendor and rely on the last three, so they show as *iPhone / iPad（隐私 MAC）*, *三星 手机（隐私 MAC）* and so on; a newly joined device has a DHCP fingerprint after its next renewal or Wi-Fi reconnect. The device page says which signal was used. Both active collectors can be switched off under *Settings → Device recognition*.
- **Proxmox VMs:** with a read-only Proxmox API token, VMs show their name from Proxmox and a *PVE 虚拟机 #id* tag.
- **Aliases and notes:** the alias you set is used everywhere in the panel (forwards, controls, search). Any characters are allowed, including apostrophes and mixed case.
- **Presence:**
  - Every 30 seconds the router re-checks idle devices (re-ARP); only a real answer counts as online.
  - A device not confirmed for 90 seconds shows as *disconnected*.
  - After the away threshold (default 10 minutes) Wharf records *left the network*. When the device returns it records *came back*, with how long it was away.
- **Static leases:** pin a device to an IP (written as a dhcp host). Scoped admins can only manage leases they created, within their quota.

### 6.5 Device profile

On a device's page:

- **Live speed:** sampled every 2 seconds.
- **Traffic trend** and **weekly pattern** (7 × 24 heatmap).
- **Where traffic goes:** drill down by category → service → company, for example *Video → TikTok → ByteDance*.
  - Rules come from the blackmatrix7 rule set, plus additions for newer platforms such as AI services. That is about 290 services, updated automatically every 72 hours.
- **Destination countries** and **active hours**.
- **Requested domains:** DNS requests merged with traffic.
- **Connection targets:** sorted by traffic. For targets the rules don't recognise, click *模拟访问* (probe). The router reads the certificate, page title and reverse DNS to work out what the target is, and labels the result as probed.

### 6.6 Traffic and world map

- **Device ranking** (download / upload), **household breakdown** and **traffic over time**.
- **World map:**
  - Animated flow lines from home, with traffic counted by country and city.
  - Anycast CDNs such as Cloudflare and Akamai count as local.
  - The map is Pacific-centred, which suits New Zealand and Asia-Pacific users.
  - The 24 h / 7 d / 30 d views are precomputed in the background, so they open instantly.

### 6.7 DNS and NextDNS

- **Data source:** the router's own dnsmasq log (default, no extra dependencies) or the NextDNS API (needs an API key).
- Query trend, block reasons, most blocked / queried domains, per-device queries (NextDNS view), resolved countries, protocols, recent queries.

### 6.8 Port forwarding

**Adding a forward**

- **LAN device** is searchable by name, IP, MAC, vendor, type, note or PVE tag; you can also type an IP.
- **Port check:** checks live for conflicts with other forwards, services the router itself listens on, and the panel's port. It also checks that the port is inside the range you were granted, and suggests free ports.
- **Multi-WAN:** a forward can be bound to one WAN interface (`extra -i <device>`).
- **Source restriction:**
  - **Restricted** (recommended): only listed countries or regions (for example New Zealand and China), or listed IPs / ranges. Countries come from the offline IP database and are compiled into an ipset.
  - **Everyone:** open to the world.
  - **Deny list:** extra IPs / ranges to block, in either mode.
- The result is a standard OpenWrt `firewall` redirect with structured information in its comment (creator, device, purpose), and it is visible in LuCI too.

**Usage and connection analytics** (the *24h 用量* column, or forward details → *查看流量与连接记录*)

- **What runs behind the forward:** the router connects to the target port and identifies the service, for example:
  - `SSH · OpenSSH_10.0`
  - `HTTPS · openresty`
  - `FTP · SmbFTPD`
  - `HTTP · nginx "fnOS"`
  - RDP, VNC, MySQL, Redis, Telnet …

  If the target is offline or the port is closed, it tells you.
- **Usage:** inbound and outbound bytes separately; 24 h / 7 d / 30 d with one point per hour (or day).
- **Who connected:** for each source IP you get country, city, network (ASN), connections, bytes, session time, last seen, and a verdict:

  | Verdict | Rule |
  |---|---|
  | Real use | long sessions, still connected, or real data exchanged |
  | Bulk | more than 10 MB in one connection |
  | Possible brute force | repeated short SSH connections under 1 minute and 15 KB (like password attempts) |
  | Scan / probe | connected but exchanged nothing (under 600 bytes) |
  | Scanning organisation | ASN of Censys, Shodan, Shadowserver and similar internet-wide scanners |

- **Live connections:** every open connection (who, since when, how much).
- **Recent connections:** the latest 150, each classified (probe / short / session / long session / bulk).
- **Source countries:** connections per country.
- **Findings:**
  - how much of the traffic is scanning
  - which IPs look like brute force
  - advice when a risky service is exposed (Telnet, FTP, databases, Redis, RDP, VNC, plain-HTTP logins; disable password login for SSH)
  - a note when the forward sits behind Cloudflare, since real visitor IPs are then only in your web server's logs

> Scope: only inbound connections through configured port forwards are counted. UPnP mappings and forwards to the router itself are not included.

### 6.9 Device controls

From any device → *访问控制* (access control):

- **Block** with one click. It cuts the internet only: the NAS, printers, casting and other devices at home still work, and so does the router's web interface. With *also block the router* the device cannot reach the router either while it is blocked (now or on a schedule), apart from DHCP and DNS; it cannot be turned on for the device you are using.
- **Deny / allow lists** by service (for example "TikTok" or "Games") or by domain. The ipsets are built dynamically from DNS answers.
- **Schedules** by weekday and time, for example weekdays 22:00–07:00.
- **Block access to router ports**, for example keep a device away from the router's SSH or LuCI.
- **Force router DNS** so the device cannot bypass blocking with its own resolver.
- **Allow connectivity checks while blocked** so phones don't keep switching networks because they think there is no internet.

All active controls are listed together on the *设备管控* page.

### 6.10 Network tools

| Tool | What it does |
|---|---|
| **Route trace** | Like OpenTrace / NextTrace. ICMP, TCP or UDP; each hop shows IP, reverse DNS, country / city, ASN and network, average / best / worst latency and loss; the path is drawn on a map. |
| **TCP ping** | Is a port reachable? Refused or silently dropped? How fast? |
| **DNS comparison** | Ask the router, AliDNS, Tencent, Cloudflare, Google and Quad9 (or your own) the same question at once, and compare answers and times to spot pollution or blocking. |
| **HTTP test** | Open a URL from the router and split the time into DNS, TCP connect, TLS handshake, waiting for the first byte, and download. |
| **This device ↔ router speed** | A browser speed test between the current device and the router (Wi-Fi / cable), with nothing to install. |
| **iperf3 server** | The router acts as an iperf3 server for 10 minutes (LAN only, then it stops by itself). The page gives copyable client commands and lists every result. |
| **iperf3 client** | The router tests against a NAS, PC or VM; direction, TCP / UDP and parallel streams are selectable. |
| **Scheduled monitors** | See below. |
| **LAN scan** | Sweeps the subnet (about 10 s) to find devices with static IPs, devices that ignore ping, and 32 common ports (SSH, web, SMB, NFS, printers, cameras, Proxmox, Home Assistant …). Web ports are clickable. |
| **Packet capture** | See below. |
| **Wake-on-LAN** | Send a magic packet to a LAN device. |
| **UPnP** | Turn UPnP on or off, and view or delete the mappings devices created. |
| **Local DNS records** | Make LAN devices resolve a name to an IP (for example `nas.home`). |

**Scheduled monitors**

- **Probe types:** **ping** or **TCP connect**, every 1–60 minutes, 3–30 probes per round.
- **Fresh source ports:** TCP probes use a new source port each time. If one path of a load-balanced link is broken, this shows up as a steady share of failed connections, which ping usually misses.
- **Alerts:** two bad rounds in a row (unreachable, loss or latency over threshold) trigger an alert through your channels. Recovery is reported too, with how long the problem lasted.
- **History:** kept for 30 days, with latency and failure-rate charts for 6 h / 24 h / 7 d / 30 d and a **CSV export** that you can attach to an ISP ticket.
- **Templates:** Telegram Singapore / Miami, Cloudflare, AliDNS, AWS Singapore / Sydney.

**Packet capture**

- **Choose an interface.** The page explains what each one sees:
  - **LAN:** each device's own IP before NAT. Use it to investigate one device.
  - **WAN:** what actually goes over the ISP line. Use it for international routing or ISP issues.
  - **All interfaces.**
- **Filters:** device / IP, port, protocol (TCP / UDP / DNS / ICMP), or a raw tcpdump BPF expression. The expression is compiled first, so mistakes are reported immediately.
- **Limits:**
  - Duration: 30 s to 30 min.
  - File size: 10 to 200 MB.
  - *Headers only* for privacy and smaller files.
  - Option to exclude the panel's own traffic.
- **Automatic analysis**, in the spirit of Wireshark's Expert Info:
  - **TCP health:** handshake success rate, failed handshakes (SYN without answer), median and P95 handshake time, retransmission rate, resets, zero windows, duplicate ACKs, MSS.
  - **DNS:** queries, average and P95 time, failures (SERVFAIL / REFUSED), unanswered queries, slow queries, top names, resolvers used.
  - **TLS server names** (SNI) and HTTP hosts: which sites were visited.
  - **ICMP:** unreachables (including "fragmentation needed", the MTU problem) and TTL exceeded.
  - **Overview:** timeline of traffic and retransmissions, protocol and service mix, top hosts, packet sizes.
  - **Conversations:** problems first, with an "only show problems" filter.
- **Download** the pcap for Wireshark.
- Captures can contain content, so they need a **separate permission**, and starting, downloading and deleting are all audited.
- Captures are kept in router RAM (up to 12 files, 600 MB in total) and are lost on reboot or panel upgrade. Download the ones you want to keep.

### 6.11 System

- **Hardware:** CPU (load, cores), memory, disk, temperature (VMs usually have no sensor), connection count.
- **Dependencies:** see section 5.
- **Plugin services:** switch common iStore / OpenWrt plugins; critical ones warn first.
- **System log:** `logread` / `dmesg`, searchable.
- **Reboot** and **scheduled reboot** (weekdays + time, written to crontab).
- **Backup and restore:**
  - Uses `sysupgrade -b`, so it contains all of `/etc`, including passwords and keys.
  - Before restoring, the contents are listed for you to confirm.
  - Super admin only.

### 6.12 Alerts

- **Channels:** ServerChan and Telegram bots. You can add several; their addresses are masked in the UI and the audit log. For Telegram only the bot token is needed (with or without the `bot` prefix, or as a whole getUpdates address): leave the Chat ID empty and the panel finds it from the bot's recent messages; with several chats, *自动获取* lets you pick one.
- **Rules:**
  - new device joined
  - internet down / back: the whole home's internet unreachable for N minutes, and again when it recovers
  - device left / came back (two separate switches): a device not seen on the network for N minutes (10 by default, the same rule as the dashboard's arrivals and departures) has left; when it shows up again it is back, with how long it was away. Either the selected devices (family phones, a NAS, cameras …) or every device; several devices in the same minute become one message. A watch list saved by 0.18 or earlier carries over
  - single line down / back: with several WAN lines (multi-WAN / mwan3), one of them down for N minutes even though the home is still online; never sent with a single line
  - new devices: phones and laptops with private addresses change MAC; one with the same name as a known device is recognised and not reported, and all randomised MACs can be ignored
  - traffic spike, per hour or per day, with per-device thresholds (a TV, say) and devices left out (a NAS, backup machines)
  - DDNS update failed; monitor down / recovered
  - proxy users at 80 % and 100 % of their traffic, expiring within 3 days and expired, over their IP limit; proxy certificates with under 20 days left and not renewing (daily)
  - panel access denied (someone tried to log in from somewhere not allowed); action waiting for approval
  - every rule has its own switch
- **Quiet hours:** urgent alerts such as WAN down are still sent.
- **Log:** where every alert went and whether it succeeded.
- **Layout:** titles start with an icon for the kind of alert (🏠 back, 🚪 left, 🆕 new device, 🔴 down, 🟢 recovered, 📈 traffic …) and end with the panel name, e.g. "🏠 Alex 的 iPhone 回来了 · Home"; the body gives each device a block: its name in bold, then its type (🏷), IP and MAC (🌐) and times (🕐). Telegram shows bold text, ServerChan renders Markdown.
- **Devices arriving together, one message:** left / came back alerts wait until 3 minutes pass without another arrival or departure (10 at most), so family members coming home a few minutes apart give one "3 台设备回来".
- **Times and time zone:** every message ends with its time and zone, for example "🕒 2026-11-01 08:42 NZDT（新西兰 · UTC+13）". A departure gives when the device left and how long it had been home; a return gives the return and leave times and how long it was away, with the device's model, system, IP and MAC. The zone is set under *Settings → Panel name* and follows the router by default.

### 6.13 Settings

- **Panel name, subtitle and time zone** (the zone is used in alerts; empty follows the router).
- **Device recognition:** DHCP fingerprints (dnsmasq logs the parameters devices ask for) and asking devices for their name and model (mDNS / UPnP, every 10 minutes); see 6.4.
- **Panel names (public access and passkeys):** the local name `wharf.<your LAN domain>`, and optional public names (several, e.g. `wharf.example.com`):
  - the router answers them at home; one Let's Encrypt certificate covers them all, obtained through a Cloudflare DNS challenge (account or separate token) and renewed automatically;
  - each name shows how public DNS resolves it; one that does not point home yet can be kept up to date with *用 DDNS 维护* (an A record under the Cloudflare account, checked every 5 minutes, refreshed daily);
  - **how the internet gets in (either or both):** *through 443* reuses the proxy extension's SNI front, which hands these names to the panel (no port in the address; 1Panel sites and proxy nodes are not affected) and passes the visitor's real address with the PROXY protocol, so access control still applies (keep the names DNS-only, grey cloud). *Open the panel port* allows the panel's port on the WAN (the same switch as LuCI's *allow access from the internet*), with `:7080` in the address;
  - **through Cloudflare's proxy (orange cloud)**, per name: the panel turns the record's orange cloud on and adds an Origin Rule to the zone (described `wharf panel …`; other rules are left alone) that sends the name to the panel's port; that port is opened on the WAN to Cloudflare's addresses only (rule `owp_panel_cf`), and the address stays `https://name`. Cloudflare's connections get the **Cloudflare origin certificate** when there is one — paste the one your websites already use (e.g. `*.example.com`) or let the panel request a 15-year one through the API — and the Let's Encrypt certificate otherwise, which works with both *Full* and *Full (strict)*. At home the router answers the name with the home WAN address, which loops back into the 443 front and on to the panel, so the address has no port there either (that route serves home devices only unless *through 443* is on). `CF-Connecting-IP` is believed only on connections from Cloudflare's ranges, so access control still sees real visitors. The token needs *SSL and Certificates → Edit* (pre-filled by the link) and *Origin Rules → Edit* (added by hand). Cloudflare traffic on 443 still goes straight to the website forward as before;
  - public access is subject to the panel's access control: check its internet rules (for example, your country only) before opening it.
- **Approval for sensitive actions:** choose which actions by scoped admins need super-admin approval (plugin switches, reboot, port forwards, device controls …).
- **Retention and thresholds:**
  - Audit 365 days, visitor log 90 days.
  - Traffic detail 7 days, with 1 GB total; the oldest detail is dropped first.
  - Away threshold 10 minutes.
- **Router agent:** connection status and version.
- **IP database:** DB-IP Lite (City + ASN), updated monthly.
- **Content rules:** version and update interval.
- **NextDNS:** API key and profile.
- **Proxmox VE:** address, read-only token, certificate fingerprint.
- **Version & updates:** online updates, see 6.14.

Every settings change is audited and can be restored.

### 6.14 Online updates

Wharf updates from GitHub Releases (default repository `wangsirco/wharf`), **one component at a time**:

| Component | Contents | How it updates |
|---|---|---|
| Web UI | every page you see in the browser (about 700 KB) | swapped in immediately, **no restart**; just reload the page |
| Program core | router agent + panel backend + LuCI page (about 15 MB, for your router's architecture) | installed by the agent through opkg; services restart for about 10 seconds, **your network is not affected** |
| Content rules | recognition rules for about 290 services | always updates itself periodically |
| IP & network database | DB-IP Lite | always updates itself monthly |

- The panel checks every 12 hours (this can be turned off) and shows the super admin a badge when there is something new.
- *Settings → Version & updates* lists each component's current version, whether it needs updating and how much it will download. One click applies the update.
- A release that only changed the UI downloads only the UI bundle. The program package is downloaded only when the program changed.
- **Security:**
  - Every release carries a manifest signed with the maintainer's ed25519 key, and the panel checks it against the public key built into it.
  - Nothing is installed unless the signature and every file's SHA-256 match.
  - Only the super admin can update, and every update is audited.
- If a new UI misbehaves, one click restores the UI built into the program.

### 6.15 Proxy extension (Xray)

Run proxy nodes on the router itself, for you and your friends, without setting up a separate Linux box and panel on the LAN. Open *代理* (Proxy) in the sidebar.

**Installing:** this is an optional extension and is not part of the package. The super admin picks a version on the *Proxy* page and installs it online:

- The core is downloaded from the official XTLS/Xray-core GitHub release and checked against the release's own SHA-256 (about 13 MB).
- You choose the version: a stable release (recommended) or a pre-release. Only versions that the generated configuration works with are listed (v26.1.23 and later).
- Before installing, Wharf checks the CPU architecture and free space. After installing, it runs a self-test and checks the existing nodes against the new core before switching. If the new core fails to start, it rolls back to the previous one.
- The core lives in `<data_dir>-proxy` (for example `/mnt/data/owp-proxy`) and runs as **nobody** under `/etc/init.d/wharf-proxy`. The xray that PassWall / OpenClash installed is neither used nor touched.
- *Extension settings* (扩展设置) switches versions, shows the error log and uninstalls the extension. Uninstalling stops the service, closes every node's port and deletes the core and certificates; nodes and users stay in the panel and come back after a reinstall.

**Nodes:** each node is one entry point. Supported combinations:

| Protocol | Transport | Security | Notes |
|---|---|---|---|
| VLESS | RAW + Vision / XHTTP / gRPC | REALITY | recommended; no domain or certificate needed |
| VLESS | RAW + Vision / XHTTP / WebSocket / gRPC / HTTPUpgrade | TLS | your own domain; WebSocket works behind a CDN |
| Trojan | RAW / WebSocket / gRPC | TLS / REALITY | |
| VMess | RAW / WebSocket / gRPC / HTTPUpgrade | TLS / none | for older clients |
| Shadowsocks 2022 | — | built in | UDP supported, simplest setup |
| Hysteria 2 | QUIC (UDP) | TLS | faster on lossy links |

When you save a node, the panel generates the full Xray configuration and has Xray check it (`xray run -test`) first. Nothing changes on the router unless it passes; if it fails you see Xray's reason.

**Entry and firewall:**

- **Own port:** the node takes one public port. Wharf writes a standard firewall redirect (`owpx_n<id>`, from the public port to the port Xray listens on) and checks conflicts with the same rules as port forwards: ports the router itself uses, existing forwards, and ranges granted to other admins. The rule goes away when the node is deleted or disabled. These rules appear in the *Port forwards* list, marked *proxy node* and read-only.
- **Shared 443 (routed by name):** public port 443 goes to the panel's front (`owpx_front`). The front reads the server name (SNI) from the TLS handshake. A node's name is passed, untouched, to that node, with a PROXY protocol header so Xray sees the real client address. Everything else (scanners, people opening the IP, unknown names) sees an ordinary website. The router's own 443 on the LAN is not affected.
- **When public 443 already belongs to another server** (your website, for example), choose in *Extension settings* how they share it:
  - **Share 443** (recommended): the old forward is not changed at all, and nothing changes on the server behind it (1Panel, say). 443 from Cloudflare's addresses still goes straight to the forward (a proxied site's visitors all arrive that way; the ranges are refreshed daily). 443 from every other source is redirected by the agent, ahead of the firewall, to the front (iptables chains `owp_pxy` / `owp_pxyin`, ipset `owp_pxy_skip`). The front only reads the server name in the TLS handshake: node names go to Xray, everything else is passed unchanged to the old server **from the visitor's own address** (transparent: IP_TRANSPARENT; the replies are marked by the mangle chain `owp_pxyt` and routed back to the front through table 207), so the site's logs still show real visitors. Devices at home that use the public name also go through the front (the router is their source then). The front runs as nobody and keeps only CAP_NET_ADMIN.
  - On fw4 (nftables) systems the same split lives in a table of its own, `ip wharf_pxy`, which fw4 reloads leave alone: the redirect runs just before fw4's dstnat, and replies are recognised by a connection mark that the front's own outgoing connections (as nobody) receive, so no socket match module is needed. The table is removed with the extension or the panel.
  - **Connect 1Panel** (optional): when the server behind the forward is 1Panel, turn on *Panel settings → API* there, copy the key, allow the router's LAN address, and enter both here. The panel only reads the website list (every 10 minutes), shows it on the settings page and refuses node names that belong to those sites. Nothing on 1Panel is changed.
  - **Take over** (older option, shown only if it was chosen before): every source reaches the front, and the old forward is paused (tagged `wharf_adopted`) until it is no longer needed.
  - **Don't share**: 443 stays with the old forward; nodes use their own ports.
- **Shared port** (extension settings): the public port the nodes share is 443 by default and can be changed to 8443, 2053 and so on — for lines whose provider blocks 443, or to leave 443 entirely to another service. Let's Encrypt only validates on 443, so TLS nodes then use self-signed certificates (the import links carry the fingerprint, so clients still verify them) and the subscription link includes the port. The panel refuses the change while a node still uses Let's Encrypt and names that node. The ways of sharing with an existing forward described above work on this port too.
- When the panel's *public address* is a name (`proxy.example.com`), the front gets a certificate for it in the shared modes and subscription links use it.

**Certificates:** TLS nodes can get Let's Encrypt certificates automatically (TLS-ALPN validation on public 443; port 80 is not needed; renewed automatically) or use a self-signed one. Links for self-signed nodes carry the certificate fingerprint (`pcs` / `pinSHA256`), which Xray 26 clients verify; `allowInsecure` is kept for clients that only know that.

**Users:** each proxy user has a key and a subscription address, and can have:

- the nodes they may use;
- a traffic limit (up + down; paused automatically when used up) and a monthly reset day;
- an expiry date (paused automatically);
- a limit on simultaneous source IPs (new addresses beyond it are refused and you get an alert);
- access to your home network (off by default: proxy users reach the internet only, never the NAS, the router or other devices; only the super admin can turn it on).

*Links & QR codes* shows an import link and QR code per node, plus the subscription link (needs the shared-443 front running). Regenerating the key invalidates old links at once.

**Overview (big screen):** current up / down rate (every 3 s), today's and this month's usage, users and addresses online; each node's live rate and usage; the usage trend and top users; who is connected, from which address and where. Live rates come from the router's connection table. Totals come from Xray's counters; with Vision, Xray books a connection's bytes when it closes, so long connections show up after they end.

**Usage:** the bar-chart icon on a node or user (or a node card) opens its usage for the last 1 / 3 / 12 hours, today, yesterday, 7 / 30 days, this or last month, since it was created, or chosen dates: total, up / down, average per day, the busiest hour or day, a chart, and who used it (or which nodes); a row opens that user's or node's own usage. The last three days are kept in 5-minute steps, older periods by the hour for 400 days. Lists show each node's and user's lifetime total.

**Access records:** which sites proxy users reached (destination name / IP, port, count, source address and location; services the rules recognise are named), merged per minute and kept 30 days by default. Connections refused by a rule are marked. *Source IPs* lists every address a user connected from. To the outside world your friends' traffic comes from your home IP; these records let you account for it.

**Rules for every proxy user** (extension settings): block BitTorrent (on by default), blocked destination ports (25 by default, against spam), blocked sites (domains, including subdomains).

**Camouflage site:** a clean built-in home page, your own HTML, or a reverse proxy to a site (your NAS's web page, for example). A *site domain* gets a certificate automatically and is used for subscription links.

**Multiple admins:** the permission `proxy.manage` decides who may use the extension. The super admin sees and changes everyone's nodes and users. Scoped admins see only their own; their nodes' ports must be in their granted ranges, their users can only use their own nodes, and they cannot allow LAN access. Quotas `max_proxy_nodes` (default 2) and `max_proxy_users` (default 10). Every change is audited (keys are hidden in the audit).

### 6.16 Dynamic DNS

Keeps DNS records pointing at the router when the public IP changes. *动态域名 DDNS* in the sidebar (super admin).

- **Cloudflare account (recommended):** *打开 Cloudflare 创建令牌* opens Cloudflare's token page with the permissions already chosen (read zones, edit DNS, all zones): *Continue* → *Create token*, paste it back. Then:
  - **quick add:** pick the domain, type a subdomain (empty = the domain itself), IPv4 or IPv6 and a plan, *添加并更新*;
  - **take over existing records:** the zone's A / AAAA / CNAME records are listed; *接管* hands one to the panel, which keeps it on the home IP (and turns the orange cloud off);
  - the panel's own names and their certificate use the account too.

  Cloudflare does offer OAuth sign-in for third-party apps, but it needs a fixed, registered callback address that a panel at wharf.lan or an IP cannot give, hence the one-click token: it can only read zones and edit DNS, and can be revoked at Cloudflare at any time.
- **Plans:** recommended (check the IP every 5 minutes, update on change, force a write daily), real-time (every minute, forced every 12 hours), relaxed (every 30 minutes, weekly), timer only (no watching, write every 10 minutes). When editing, *how often to check* (1 / 5 / 10 / 30 minutes) and the forced refresh (6 hours to weekly, or any number of minutes up to 7 days) can be set freely.

- **Providers:** Cloudflare, Alibaba Cloud DNS, Tencent Cloud DNSPod, GoDaddy, Porkbun, Namecheap, DuckDNS, any DynDNS-compatible service (No-IP, Dynu, HE.net, Oray …), and a custom URL (with `{ip}` `{domain}` `{type}`).
- **Name:** the full name, any depth (`home.example.com`, `a.b.example.com`). Wharf finds the zone it belongs to and creates the record if it does not exist. A (IPv4) and AAAA (IPv6) are separate entries.
- **Where the address comes from:**
  - *Auto*: the WAN interface's address when it is public, otherwise public "what is my IP" services (for modem dial-up or CGNAT);
  - *Interface only* or *services only*;
  - with several WANs, pick the interface; the "what is my IP" requests also leave through it;
  - services are tried in order (ipify, icanhazip, ip.sb, DNSPod, Cloudflare), and you can add your own URL. *Detect now* shows what every source sees.
- **When to update (either or both):** as soon as the address changes (by default the interface is checked every minute and services every 5 minutes; adjustable), and / or a forced refresh on a timer (up to 7 days).
- Each entry keeps a history (address changes, manual updates, failures). Failures send an alert (once per streak).
- Credentials are stored only in the panel database and shown with the last 4 characters. Give the panel a token that can only edit DNS (each provider's note says how).
- For Cloudflare you can choose whether the record is proxied (orange cloud); keep it off for names used by proxy nodes or port forwards.

### 6.17 Network interfaces

*路由器 → 网络接口* (`network.view` to look, `network.manage` to change).

- **Connection card:** online or not, how long the line has been up, the **public IP** (click to copy) plus protocol, WAN address, gateway, DNS, IPv6 and firewall type.
- **Public address check:** besides the WAN interface's own address, Wharf asks several lookup services (DNSPod, IP.SB, ipify, icanhazip, Cloudflare), leaving through the WAN, which address the outside sees, and compares:
  - **Real public IP**: the outside sees the WAN address, so home is reachable. When the address can change (PPPoE / DHCP) it offers to set up DDNS, opening the DDNS page with the interface filled in; records already pointing here are listed.
  - **Outside sees another address**: usually a proxy plugin routing the router's own traffic, or a second NAT at the ISP.
  - **Router behind a modem**: the hop beyond the modem tells whether the modem holds the public address (switch the modem to bridge mode or make the router its DMZ host) or upstream is still private.
  - **Carrier-grade NAT**: the WAN or the hop beyond the modem is in 100.64.0.0/10. Ask the ISP for a public IP, use public IPv6 + DDNS, or a tunnel.
  - "检测明细" lists what each service saw and the first hops; results are cached for 10 minutes, with a re-check button.
- **One card per interface** (LAN, WAN, WAN6, any WAN2 / IoT you add): addresses, gateway, DNS, uptime, device and bridge ports, cable and link speed, traffic, MAC, firewall zone, mwan3 state and netifd errors. Restart, stop / start, edit, delete (not LAN).
- **Editing:** DHCP, static, PPPoE, DHCPv6, bridge-only and any other protocol the router has; address / mask / gateway, PPPoE account (a saved password is never shown), device, firewall zone, ISP DNS on/off, MTU, metric, MAC clone, auto start.
- **Apply, then confirm:** changes take effect at once and a yellow bar asks you to keep them. Without a confirmation within 90 seconds (4 minutes when the LAN address changes) — or if the router or Wharf restarts meanwhile — the router puts the previous configuration back. Snapshots live in `/etc/wharf-rollback` until confirmed or restored.
- **Diagnose:** cable → address (recognises rejected PPPoE accounts and dial timeouts) → ISP gateway (ARP when it ignores ping) → internet → DNS (router vs public resolver) → web, then says whether the fault is at home, the account, the ISP, or DNS / a proxy plugin.
- **Outage bar:** the router pings the internet every 10 seconds; when it can't, every page shows a red *外网断了* bar with a link to the diagnosis. Physical ports and a 30-day outage history are on the same page.

### 6.18 DHCP and DNS

Address pools (range, lease time, DNS and gateway handed out), upstream DNS (recognises NextDNS, SmartDNS, OpenClash … as the upstream), cache, local domain, rebind protection, AAAA filtering; static leases with IP / MAC clash checks and a one-click "keep this address" from the lease list. Changes apply directly and are audited and restorable.

*DNS cache and troubleshooting* shows the resolver chain (devices → dnsmasq → local upstream such as NextDNS → NextDNS cloud → the domain's authoritative servers) with cache sizes, hit rate and when each was last emptied. *Look up* asks every layer for a name and compares it with the authoritative answer, naming the stale layer: a cached "does not exist", an old address, the NextDNS cloud not yet updated (only waiting helps), no such record at all, dropped by rebind protection (allow it in one click) or blocked by NextDNS. *Refresh DNS cache* empties dnsmasq's cache (it keeps serving) and restarts NextDNS when it is the upstream (about a second); `network.manage`, audited. *NextDNS maximum cache age* caps how long any answer is kept — by default a Cloudflare "does not exist" is kept 30 minutes; at 5 minutes a new record shows up at home within 5 minutes.

### 6.19 Firewall

Defaults, zones (interfaces, policies, masquerading, MSS clamping, zone-to-zone forwarding, clean-up of zones listing interfaces that no longer exist) and traffic rules (add, edit, enable / disable, delete). Wharf's own rules are hidden by default and read-only. Every change goes through apply-then-confirm. `firewall.manage` to change.

### 6.20 Plugins

- **Installed:** every LuCI app with a Chinese name, state, ports and whether they are open to the WAN; warnings when two proxy or two DNS plugins run at once or a plugin holds one of Wharf's ports.
- **Import:** the list is split into "managed by Wharf" and "OpenWrt plugins". Importing (one plugin, or all) converts every settings page of the plugin to Wharf's design once and keeps the result on the panel (page structure only, no settings values or passwords). From then on a page opens from that copy with the router's current settings filled in, and is quietly refreshed in the background (never while you are editing). Plugins installed from the store are imported right after installing. After a plugin upgrade Wharf asks to re-import; un-importing only drops the converted pages.
- **Plugin page:** start / stop / restart / autostart its services, its processes and ports (open a LAN port to the WAN with one click, as an `owpplug_*` rule). Each of the plugin's settings pages is redrawn in Wharf's design — Lua CBI pages through LuCI's own parser on the router, JavaScript views in a sandboxed iframe — and can be edited and saved (only the plugin's own config, audited, reloaded the LuCI way). Parts a plugin draws itself link to LuCI.
- **Store:** LuCI apps from the router's opkg feeds; a dry run checks dependencies, architecture, free space, clashes with installed plugins and whether Wharf already covers it before installing (with the Chinese translation when there is one). Install / remove run in the background with a live log; what Wharf installed is listed in `/etc/wharf-apps.list`. Needs `plugins.install`.

### 6.21 Cloudflare

*Links → Cloudflare*, super admins only.

- **Connection:** a token in two steps (the required permissions come pre-selected; a table lists the optional ones), checked right away: what it can do and which permission to add for what is missing. Adding a permission later only needs *Check again*.
- **Tunnel:** reach the panel from outside without opening a port, exposing the home address or having a public IP. cloudflared comes from Cloudflare's own GitHub releases (SHA-256 checked against the release notes), lives in `<data dir>-tunnel` and runs as nobody under `/etc/init.d/wharf-tunnel`; update or remove it with one click, it goes with the package. Adding a name (e.g. `wharf.example.com`) creates the tunnel, its route and a proxied CNAME (an existing record is only replaced after asking); home web services (LAN addresses) can be published too. Panel visitors arrive on a local socket only cloudflared can open, so the visitor address it reports is trusted: access control, the visitor log and passkeys work as usual. Other tunnels in the account (Berth's, for example) are listed read-only.
- **Domains:** status and security level of each domain, what Wharf uses under it (panel names, tunnel, DDNS) and Berth's sites; attack mode on / off (off restores the previous level), purge the cache, the last 7 days of requests, traffic, cache hits, threats and visitors.
- **Access:** an email code from Cloudflare in front of the panel's public or tunnel names, for the listed addresses (or `@domain`), asked daily, weekly or monthly. Needs Zero Trust on the account (the free plan is enough). Wharf only changes its own Access apps ("Wharf · …").
- With Berth: both panels show the live state at Cloudflare; attack mode and the cache are per domain and affect Berth's sites under it too (you are reminded before switching).

### 6.22 Berth

*Links → Berth*. Before pairing: what Berth (the Linux server panel of the same series) is, where to get it, and pairing in three steps:

1. Install Berth on the server.
2. Let Berth find the router, either way:
   - **LAN discovery (easiest):** click *Allow Berth to ask (10 minutes)*, then in Berth *Panel links → LAN discovery → Ask to pair*. The request appears at the top of this page with a six-digit code; when it matches the one Berth shows, *Allow*, pick what it may do and confirm your identity once more — Berth finishes pairing by itself. Only requests from the home LAN are taken; the window closes after 10 minutes.
   - **Enter the address:** two kinds are offered. On the same LAN, `https://wharf.lan:<port>`; the fingerprint Berth shows should match the one on the page. Across networks, a public name from *Remote access*, which presents a public certificate (e.g. Let's Encrypt): Berth checks it by name and the fingerprint differs, as it should.
3. Allow it in Wharf (the manual way goes through the approval page).

Once paired: open Berth without signing in, the pairing's scopes, user mapping and unpairing, and the **link status**: LAN / Tailscale (encrypted) / public (direct, through Cloudflare, CloudFront, Fastly or a proxy), latency and jitter measured every 30 s, the peer's address and country (local database only) on public paths, with a note that a CDN or proxy decrypts the traffic. Berth's addresses (LAN IP, `.lan` name, public name) are tried LAN first, switching to the next when one fails. Once both sides speak the new protocol, signed requests carry a token id instead of the token.

New scope *local names*: Berth may register its own names in the router's DNS (e.g. `mini.lan`, pointing only at the Berth hosts, at most 5) for passkeys; they are marked *registered by Berth* on the DHCP / DNS and tools pages, can be deleted by hand and go away with unpairing. Protocol: `docs/BERTH.md` §8.

### 6.23 Page contents and the setup wizard

- Pages with many sections get a table of contents: on the right of wide screens, a strip of chips under the top bar elsewhere, following the scroll position.
- The first-login wizard asks where the panel is opened from (home only / outside without a public IP / with one) and ends with the next useful things in that light: tunnel or public name, alerts, importing plugins, DDNS, pairing with Berth, accounts for family. *Setup wizard* in the user menu opens it again.

### 6.24 Remote access

*Management → Remote access*: how the panel is reachable now and what the public address check says (e.g. a carrier-grade NAT address on the WAN); four ways — direct, Cloudflare Tunnel, Tailscale, LAN only — the one that suits the line marked; the chosen one's steps right below. The Cloudflare tunnel is done in this card: connect a token in a dialog (permissions listed), see exactly which permission is missing, pick a name and whether to require an email code (recommended), and one button installs cloudflared, creates the tunnel, DNS record, route and Access app — undone if any step fails; *Stop* removes it all. Names protected by Access let Berth's signed calls through. After a name is opened, the page offers to add a passkey there, carrying the sign-in over with a one-time link (60 s, once). Signing in with a passkey-only or password + passkey account on a name without its passkey now says where its passkey is and how to add one here; password accounts sign in and are offered to add one.

### 6.25 Undo

After saving a change that can be restored (settings, users, device details, port forwards, router configuration …) a toast offers *Undo* for 10 seconds. Only the author can undo, within two minutes; older changes are restored by a super admin from the audit log.

### 6.26 The overview's verdict

The overview starts by saying whether things are fine: "一切正常 · 23 devices online · 1.2 GB today", or the most pressing problem with a link — the internet is down, NextDNS is not running (nothing resolves), a network change awaits confirmation, a DDNS update failed, the panel's certificate is about to expire, the Berth link is broken, approvals are waiting, a plugin needs re-importing. When the router sends incomplete data only the affected card shows "no data for now".

### 6.27 Settings tabs and searching settings

- *Settings* has four tabs: general, data sources, remote access & links, updates & maintenance. A dot marks tabs with unsaved changes; *Save* saves them all.
- Search (⌘K) also finds settings — "Passkey", "attack mode", "DNS cache", "static IP", "version" — and opens the page at that section.

### 6.28 Errors in plain words, retried by themselves

- While the router upgrades or restarts a service, pages say so and retry by themselves (waiting a little longer each time) instead of showing a raw error.
- Common technical errors are explained with what to do next (storage full, package not in the feeds, download failed, Cloudflare token invalid or missing a permission, name does not resolve, untrusted certificate).
- A page that cannot be drawn shows *Retry* with the technical details folded away; after a panel update the page reloads once by itself.

### 6.29 On phones

- Tables (visitor log, audit log, NextDNS statistics, traffic, device controls) become cards with labelled fields.
- A bar at the bottom of the screen: overview, devices, cut off (device controls), refresh DNS, open Berth (search when not paired).

### 6.30 Access addresses: one name at home, one outside, no ports

*Settings → Remote access & links → Access addresses*: the LAN address (`https://wharf.lan` by default, can be renamed — passkeys added on the old name must be added again), with *Without a port (recommended)*: the router's 443 is shared so the panel's names go to Wharf and everything else (LuCI by IP) stays with LuCI. The card checks whether this device can open the name and, if not, shows how to trust the certificate on Mac, iPhone, Windows, Android or Linux. The public address comes from *Remote access*; the fallback `https://<router IP>:7080` is folded away. Opened by IP or an old name, the panel moves to the LAN name when this device can open it, otherwise a bar says how to fix it. The setup wizard has a step for this, on by default.

Pairing with Berth starts with *same LAN* (both use LAN names) or *public* (both use public names); switch later without pairing again. The link uses that pair only and says which name and which step fails. *Open Berth* picks Berth's LAN or public name from where the panel was opened, asking (with "remember for this device") when unsure. The new scope *statistics* lets Berth's overview show Wharf's devices, traffic, visitors and DNS figures (read only).

### 6.31 Whole-home blocking and asking before leaving

**Whole-home blocking** (top of "Device control", or "全家拦截" in the menu): sites that no device of the home can open, for example a game platform.

- **The list**: services (rule library), domains or IPs, as in a device's blocklist. A domain includes all its subdomains.
- **Blocked in the router's DNS**: dnsmasq answers `0.0.0.0` for the listed names, so browsers fail at once. Only those names are affected, not other sites on the same CDN. When the list changes, dnsmasq restarts once, so the home cannot look up names for about a second; open connections stay. If dnsmasq does not start with the new list, the old one comes back. IPs and ranges go through the firewall.
- **Exempt devices** are not affected by the list. Their DNS queries are sent to a separate DNS entrance run by Wharf (port 5354 on the router), with the same upstreams and local names as the home's DNS but without the list. While that entrance is not running, the redirect is removed: exempt devices are blocked like everyone else for that time, never left without DNS. Their own lists, cut-offs and schedules still apply.
- **Devices not using the router's DNS** (set to, say, 1.1.1.1 or an acceleration / unblocking DNS) get around the list. The page lists those seen in the last hour; each can be sent to the router, and none is by default. Once sent, the DNS set on the device no longer works and DoT (port 853) is refused; Android phones with "Private DNS" set to a provider stop resolving until it is set back to "Automatic".
- **Built-in encrypted DNS**: while the list is on, the router says `use-application-dns.net`, `mask.icloud.com` and `mask-h2.icloud.com` do not exist, so Firefox's automatic DoH and Apple's iCloud Private Relay pause at home (and resume elsewhere) instead of getting around the list. Exempt devices keep them. Other apps with their own DoH may still get around.
- **The main switch** pauses the list and keeps it and the exemptions.
- **Permissions**: the list affects everyone, so it takes both `access.manage` and `network.manage`. The panel's own names and the online checks of phones and computers cannot be listed. Changes are audited and can be undone.

**Which devices a list affects**: Device → "Access control" starts with "Who should not reach a site? This device / the whole home", and the list there says it is for this device only. While the whole-home list is on, the page says whether it also blocks this device, and names any allow-listed site the whole-home list still blocks.

**Unsaved changes**: on access control, whole-home blocking, settings, panel access control, scheduled reboot, DNS settings, firewall defaults and plugin settings, a bar stays at the bottom of the screen while there are changes. Leaving — another page, the browser's back button, another tab of the device page — first asks: save and leave, keep editing, or leave without saving. A name typed in the box but not yet added counts as a change and is saved with the rest.

---

## 7. Multiple admins and permissions

### 7.1 Roles

- **Super admin:** every permission, plus users, approvals, audit, visitor log, alerts, access control and settings.
- **Scoped admins:** created by the super admin with the permissions below. Scoped admins cannot see or change each other's forwards, leases or controls.

### 7.2 Permissions

| Permission | Group | Allows |
|---|---|---|
| `dashboard.view` | Dashboard | system status, live traffic, network page |
| `devices.view` | Devices | online devices, IP, MAC, names |
| `devices.manage` | Devices | naming devices, static leases (own only) |
| `forwards.view` | Forwards | own forwards, with usage and connection records |
| `forwards.manage` | Forwards | add / change / delete own forwards |
| `traffic.view` | Traffic | destinations, statistics, profiles, world map, DNS |
| `access.manage` | Controls | block, allow / deny lists, schedules |
| `system.view` | System | hardware, plugin status, logs, UPnP, local DNS, dependency status |
| `system.manage` | System | reboot, scheduled reboot, plugin switches, UPnP, local DNS |
| `tools.wol` | Tools | Wake-on-LAN |
| `tools.diag` | Tools | route trace, TCP ping, DNS / HTTP tests, speed tests, LAN scan, monitors |
| `tools.capture` | Tools | packet capture, analysis, pcap download (can see content; grant carefully) |
| `proxy.manage` | Proxy | use the proxy extension: own nodes and proxy users (ports within the granted ranges; cannot see others') |
| `network.view` | Network settings | see interfaces, public IP, DHCP / DNS, firewall (read-only) |
| `network.manage` | Network settings | change / restart / add / delete interfaces, DHCP pools, static leases, DNS upstreams |
| `firewall.manage` | Network settings | change firewall defaults, zones, zone forwarding, traffic rules |
| `plugins.view` | Plugins | see plugins, services, ports and settings pages (secrets hidden) |
| `plugins.manage` | Plugins | start / stop plugins, change their settings, open their ports to the WAN |
| `plugins.install` | Plugins | install / remove LuCI apps from the opkg feeds |

### 7.3 Quotas and port-range grants

- **Quotas:** how many port forwards (default 5), static leases (default 10), proxy nodes (default 2) and proxy users (default 10) an admin may create. -1 means unlimited.
- **Port-range grants:** give an admin public port ranges (optionally per WAN) and the LAN IP ranges they may forward to, for example "8000–8010 → 192.168.1.100–192.168.1.120".
  - Ranges are exclusive between admins.
  - Someone else's range stays reserved for them, even against admins without restrictions.
  - With no grant, the admin is not restricted.

### 7.4 Approvals

Actions ticked in *Settings → Approval for sensitive actions* go into the **approval queue** when a scoped admin submits them. They only run once the super admin approves. Admins can follow their requests on *我的申请* (my requests), and a pending approval can trigger an alert.

### 7.5 Audit and restore

Every change is recorded with the time, admin, source IP, action, target and summary, together with the **old and new values** side by side, and whether it went through approval. Forwards, static leases, device controls and settings can be **restored with one click**, and the restore itself is audited too.

---

## 8. Security design

- **HTTPS**
  - By default the certificate is issued by a local CA. The CA is name-constrained to LAN addresses and local names (`.lan`, `.local`, `.home.arpa` …).
  - The server certificate is valid for 397 days and is reissued automatically when the router's IPs change.
  - You can use your own certificate instead, or turn TLS off behind a reverse proxy.
- **Panel access control** (who may even see the login page)
  - **LAN:** allow-list or deny-list by device MAC.
  - **Internet:** by country or region, based on the source IP the server sees and the offline database.
  - **IP allow / deny lists:** the deny list wins; the allow list skips the country and device checks.
  - **Browser-side IP check** (optional): the browser asks ip.sb for its own public IP and reports it, which exposes split-tunnel proxies.
  - **Browser time-zone check:** at login, the browser's time zone is compared with the IP's.
  - **Recovery:** denied visitors see an access-denied page and are logged. If you lock yourself out, use *Reset access control* in LuCI.
- **Visitor log:** each visit records the time, the visitor's local time and time zone, IP, ASN, network and browser. Mismatched time zones or public IPs are flagged.
- **Login protection:** rate limiting, session timeout, CSRF tokens, `HttpOnly + Secure` cookies, a strict CSP.
- **Agent:** every request is HMAC-signed with replay protection, and the agent listens on localhost by default. In VPS mode it can use HTTPS with a source allow-list, and the panel pins its certificate.
- **Input safety:** router commands always run as argument arrays, never through a shell. Targets, ports and filter expressions are strictly validated.
- **Secrets:** the NextDNS key, Proxmox token and alert URLs are masked in the UI and audit log, and are stored only in the panel database.

---

## 9. What Wharf changes on your router

Wharf only changes things when you use the matching feature, and uses standard configuration wherever possible.

| Change | Where | When | On uninstall |
|---|---|---|---|
| Port forwards | `/etc/config/firewall` redirects (`owpr_*`) + ipsets (`owps_*`); metadata in `/etc/config/owpfwd` | adding a forward | kept (they are your rules) |
| Device controls | `/etc/config/owpdev`; iptables chains `owp_pol` / `owp_polin` / `owp_dns`; ipsets `owp_p[bw]_*` | setting a control | chains and ipsets removed |
| Whole-home blocking | section `owp_global` of `/etc/config/owpdev`; dnsmasq snippet `/tmp/dnsmasq.d/owp-block.conf`; with exempt devices, a second dnsmasq (`/var/etc/owp-bypass.conf`, port 5354); ipset `owp_gb`; rules in the `owp_pol` / `owp_dns` chains | setting the list | snippet, entrance and ipset removed, dnsmasq restarted once |
| Traffic counters | iptables chain `owp_acct`; ipsets `owp_up` / `owp_dn` | agent start | removed |
| DNS query log | dnsmasq `logqueries` + `logfacility=/var/log/owp-dns.log` | first agent start | restored |
| DHCP fingerprints | dnsmasq `logdhcp` (same log file); results in `fingerprints.json` in the data directory | while device recognition is on (default) | restored |
| Panel names | `/etc/config/dhcp` domain sections `owpn_local` (wharf.lan) / `owpn_p0` … | panel start / setting public names | removed |
| Panel WAN port | firewall rule `owp_panel` + `owp.panel.open_wan`; `owp_panel_cf` when only Cloudflare may reach it | turned on under panel names or in LuCI | removed |
| WAN access to panel / agent | firewall rules `owp_panel` / `owp_agent` | only if you tick *allow from WAN* in LuCI | removed |
| Static leases, local DNS | `/etc/config/dhcp` (host / domain sections) | when used | kept |
| Scheduled reboot | root crontab (tagged `# owp-reboot`) | when set | kept (turn it off in the panel) |
| Optional components | opkg packages, recorded in `/etc/wharf-deps.list` | when you install them from the panel | the ones Wharf installed are removed (see section 5) |
| Byte accounting | `/etc/sysctl.d/90-wharf.conf` | when you enable it in the panel | removed |
| Panel data | `owp.main.data_dir` (database, certificates, IP database, rules; a downloaded UI goes in its `web/` folder) | while running | kept; delete by hand if you want |
| Interface / DHCP / DNS / firewall settings | `/etc/config/network`, `dhcp`, `firewall` | only when you change them on those pages | kept (your settings) |
| Confirm snapshots | `/etc/wharf-rollback/` | after an interface / firewall change until confirmed or restored | deleted then |
| Plugin settings | the plugin's own `/etc/config/<plugin>` | when you save on a plugin page | kept |
| Plugin ports opened | firewall rule `owpplug_<port>_<proto>` | when you click *向外网开放* | kept (close it on the plugin page) |
| Apps from the store | opkg packages, listed in `/etc/wharf-apps.list` | when you install them | kept |
| Proxy extension | `/etc/init.d/wharf-proxy`; core, config and certificates in `<data_dir>-proxy`; node redirects (`owpx_*`); for *split by source* the iptables chains `owp_pxy` / `owp_pxyin` and ipset `owp_pxy_skip`; for *take over* the old forward is disabled and tagged `wharf_adopted` | installing the extension, adding nodes | all removed; a taken-over forward is switched back on |

**What Wharf never does on its own:**
- restart the network or the WAN — only the one interface you restart on the interfaces page
- change the LAN subnet or WAN dial-up — changes you make there must be confirmed or they are rolled back; Wi-Fi is never touched
- upgrade firmware or kernel
- touch other plugins' configuration — unless you save a plugin page

---

## 10. Data and privacy

| Data | Kept for | Notes |
|---|---|---|
| Traffic detail (device × destination × hour) | 7 days by default, 1 GB cap | adjustable |
| Per-minute traffic | 48 hours | for live charts |
| Port-forward connections | 30 days, up to 1.5 million | one row per inbound connection |
| Monitor results | 30 days | |
| Device presence events | 90 days | |
| Audit log | 365 days by default | |
| Visitor log | 90 days by default | |
| Alert log | 90 days | |
| Packet captures | RAM only, gone on reboot | up to 12 files / 600 MB |

- **Where data lives:** everything stays on your router (or your VPS).
- **When Wharf goes online**, and every one of these can be turned off:
  - the monthly IP-database update (DB-IP)
  - rule updates (GitHub)
  - the update check (GitHub)
  - services you enable yourself: NextDNS, Proxmox, speed tests, the browser-side IP check
- **What is recorded:** traffic analytics use connection metadata (addresses, ports, byte counts) and DNS queries. **Nothing is decrypted and no content is recorded.**
- **Packet capture is the exception:** it does record content, which is why it is a separate, fully audited permission.

---

## 11. Command line and the LuCI page

**LuCI: Services → Wharf 码头**
- Switch the agent and panel on or off; set ports and WAN access.
- See the panel addresses (LAN / WAN) and copy the agent key (for VPS mode).
- Reset the super-admin password, and reset panel access control if you locked yourself out.

**Command line (on the router, as root)**

```sh
P="/usr/bin/owp-panel -config /var/etc/owp/panel.json"

$P reset-super                         # print a new super-admin password
$P reset-access                        # clear panel access control
$P setting nextdns.api_key <KEY>       # write a setting (secrets stay in the database)
$P monitor-add "Telegram SG" 91.108.56.130 tcp 443 20 5 10
                                       # name target icmp|tcp port count interval(min) loss-alert%
$P monitor-export > monitors.csv       # export every monitor round

/etc/init.d/owp restart                # restart agent and panel
logread | grep -E "owp|wharf"          # logs
```

---

## 12. FAQ

**"Cannot connect" or "not secure" when opening the panel**
Install the certificate as described in 4.3. Web apps on the iPhone home screen cannot bypass certificate warnings, so there the certificate is required.

**No traffic breakdown**
Check *System → Dependencies*: conntrack, byte accounting and ipset should all be ready. Data is aggregated per minute, so give a fresh install a few minutes.

**A device shows as "unknown device"**
This happens when there is no DHCP hostname and the vendor isn't recognised. Give it an alias on its page. For Proxmox VMs, connect Proxmox to get their names automatically.

**My phone left but still shows online**
Phones put Wi-Fi to sleep when the screen is off. Wharf shows *disconnected* after 90 s without confirmation and only records *left* after the away threshold (default 10 minutes), so phones don't flap in and out. The threshold is adjustable.

**"Who connected" is empty for a forward**
Per-connection records are collected from version 0.15 on, and only for inbound connections through port forwards. If nobody has connected, the list is empty. Hourly usage includes history and is available straight away.

**The network is slow. How do I find out why?**
1. Check WAN latency and outages on the *Network* page.
2. Use *Route trace* to see which hop is slow.
3. Watch the target with a TCP *monitor* over time. A steady share of failed connections means a path problem.
4. Capture on the WAN interface and look at failed handshakes and retransmissions.
5. Export the monitor CSV and the pcap and attach them to your ISP ticket.

This is exactly how the author proved a fault on an international route to their ISP.

**Uninstalling**
Run `opkg remove luci-app-wharf`. It removes Wharf's firewall chains, ipsets, the dnsmasq log setting and the components the panel installed. Your port forwards and the panel data directory are kept; you can delete the data directory by hand.

---

## 13. Development and building

```
cmd/owp-agent       router agent (Go)
cmd/owp-panel       panel (Go, embeds web/dist)
cmd/owp-rulegen     rule-set compiler
cmd/wharf-release   release tool: signs and uploads GitHub Releases
internal/agent      agent: uci, firewall, conntrack, DNS log, diagnostics, capture analysis, dependencies
internal/panel      panel: auth, permissions, audit, approvals, traffic, forwards, monitors, alerts …
internal/release    online updates: release manifest, signature check, web bundle
internal/tlsutil    local CA, certificate pinning, HTTP and HTTPS on one port
internal/rules      content recognition rules
internal/oui        MAC vendor database
web/                React + TypeScript + Tailwind + shadcn/ui (Base UI), ECharts maps
package/luci-app-wharf   ipk: procd service, LuCI page, install / remove scripts
docs/               manuals, screenshots, brand assets, UI kit
```

```sh
cd web && npm ci && npm run build && cd ..
go test ./internal/...
scripts/build-ipk.sh x86_64      # also aarch64 / arm
```

- **Version:** lives in `internal/version/version.go`; the build script reads it.
- **Releasing:** `GITHUB_TOKEN=… scripts/release.sh` builds every architecture, signs the manifest and uploads the GitHub Release. The signing key is held by the maintainer and is not in the repository.
- **Test mode:** `OWP_COLLECT=0 owp-agent …` serves the API without touching the firewall.
- **Internal names:** `owp-agent`, `owp-panel`, uci `owp*` and the `owp_*` chains are kept for compatibility; the public name is Wharf.

---

## 14. Third-party data and licences

- **IP geolocation and ASN:** DB-IP Lite (CC BY 4.0)
- **Content rules:** [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)
- **MAC vendors:** IEEE OUI public data
- **World map:** world-atlas (Natural Earth, public domain)
- **Front end:** React, Tailwind CSS, shadcn/ui, Base UI, ECharts, Lucide icons, Geist font
- **Speed tests:** Cloudflare Speed, Speedtest.net (speedtest-go)

Wharf itself is released under the MIT licence.

---

*Wharf is designed and built by iWSheng together with Claude (Anthropic).*
