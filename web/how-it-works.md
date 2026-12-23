# How ScrapHost Works (Technical Architecture)

Too many software sites spend ten pages bragging about "seamless magic" without telling you what ports they open, who holds your private keys, or whether your traffic is secretly proxied through somebody's cloud VM.

Here is **exactly** what ScrapHost does under the hood—both on your machine (the open-source Java client) and on `scraphost.org` (the open-source coordination monolith). You can verify every line of both in the [GitHub repository](https://github.com/fireduck64/scraphost).

---

## 1. The Short Version: Data Plane vs. Control Plane

ScrapHost **never proxies, tunnels, caches, or terminates visitor traffic** for your websites.

```text
                       CONTROL PLANE (Startup, IP Changes & Cert Renewal)
  +-------------------+   1. whoami / 2-step port-443 probe    +----------------------+
  |                   | <------------------------------------> |  scraphost.org       |
  |   Your Computer   |   2. Scoped _acme-challenge TXT        |  (v4. / v6. API)     |
  | (ScrapHost Client)|                                        +----------+-----------+
  |                   |   3. Direct ACME DNS-01 CSR                       |
  |  Listens [::]:443 | <--------------------------> [ Let's Encrypt ]    | 60s TTL
  +---------+---------+      (Private key never                           v AAAA / A
            ^                 leaves your disk)                 [ AWS Route 53 DNS ]
            |                                                             |
            |          DATA PLANE (100% Direct Peer-to-Peer HTTPS)        |
            +-------------------------------------------------------------+
                                  Visitor's Web Browser
                         (Resolves DNS, connects straight to you)
```

* If `scraphost.org` reboots for maintenance, your live websites stay up—visitors only talk to Route 53 DNS and directly to your machine on TCP port `443`.
* Your TLS private keys are generated locally on your computer and never leave your disk.

---

## 2. Binding Port 443 Without Root

When ScrapHost starts on your computer, it opens a single dual-stack HTTPS + HTTP/2 listening socket on `[::]:443` (using embedded Eclipse Jetty 12 and Java 21 virtual threads) that accepts both IPv6 and IPv4 connections:

* **Windows 10/11:** Windows has no privileged `<1024` port restriction; normal user accounts bind TCP `443` directly. On first launch, Windows Defender Firewall prompts once to allow `ScrapHost.exe`.
* **macOS (10.14+):** Darwin allows unprivileged user processes to bind ports `<1024` as long as they bind the wildcard address (`[::]:443` / `0.0.0.0:443`).
* **Linux / Raspberry Pi:** Linux blocks `<1024` for non-root users by default. Running `scripts/linux-allow-port443.sh` once sets `net.ipv4.ip_unprivileged_port_start = 443` (which applies to both IPv6 and IPv4 sockets in the Linux kernel), allowing ScrapHost to run as a regular unprivileged user.

---

## 3. Dual-Stack IP Discovery, Privacy Addresses & UPnP

Residential networks in 2026 have three common gotchas that break naive Dynamic DNS scripts:

1. **IPv6 Temporary Privacy Extensions (RFC 4941 / RFC 8981):** Windows 11 and macOS make *outbound* HTTPS connections using a rotating temporary IPv6 address that expires every ~24 hours, while the network interface *also* holds a permanent SLAAC/DHCPv6 IPv6 address meant for inbound connections. If a DDNS service blindly registers the source IP it saw on your outbound API call, your DNS record will die tomorrow—and won't match your router's IPv6 firewall rule.
   * **How ScrapHost handles it:** ScrapHost inspects local network interfaces directly (parsing `netsh interface ipv6 show addresses` on Windows and `/proc/net/if_inet6` kernel flags on Linux) to exclude `Deprecated` addresses and select your **permanent/stable global IPv6 address** ahead of temporary privacy addresses.
2. **Opportunistic IPv4 UPnP:** While ScrapHost is IPv6-first, many consumer routers have IPv4 UPnP IGD enabled out of the box. On startup, ScrapHost sends an SSDP `M-SEARCH` to your default gateway and attempts `AddPortMapping` for external TCP `443` → internal TCP `443`. If UPnP succeeds (and your ISP doesn't have you behind `100.64.0.0/10` Carrier-Grade NAT), your site works for IPv4-only visitors too.
3. **Separate `v6.` and `v4.` Observation Endpoints:** Because a single HTTPS call only travels over one address family, the client calls `https://v6.scraphost.org/api/v1/whoami` (`AAAA`-only) and `https://v4.scraphost.org/api/v1/whoami` (`A`-only) separately so both address families are tested cleanly.

---

## 4. Two-Step Port Probe & Verified DNS Publishing

Publishing an unreachable `A` or `AAAA` record breaks browsers (if you publish a dead CGNAT `A` record alongside a working `AAAA` record, IPv4-only visitors fail and dual-stack browsers stutter). And an open-source server must never let callers trick it into port-scanning third-party IPs or hijacking a neighbor's address on a shared `/64`.

Before publishing **any** initial or changed IP address to Route 53, ScrapHost runs a two-step server-issued challenge (similar to Let's Encrypt HTTP-01):

1. **Issue Challenge (`POST /api/v1/probe-challenges`):**
   * For IPv4, `targetIp` must exactly equal the HTTPS request's observed source IPv4.
   * For IPv6, `targetIp` must reside within the **same `/64` prefix** as the HTTPS request's observed source IPv6 (allowing your OS's temporary outbound IPv6 address to register your NIC's permanent IPv6 address on the same LAN).
   * The server returns a single-use, 60-second `(probeId, serverNonce)`.
2. **Live Round-Trip Probe (`GET https://<targetIp>:443/.well-known/scraphost-probe/<probeId>`):**
   * Your client arms `probeId -> serverNonce` in memory and asks the server to verify.
   * `scraphost.org` connects from the outside internet to `<targetIp>:443`, passing *only* `probeId` in the URL path, and checks that your running process returns `serverNonce`.
   * This proves both that inbound TCP `443` passes through your ISP, router firewall, and OS firewall, **and** that packets reach *your* ScrapHost process (not a router admin page or another server behind the same NAT).
3. **Independent `AAAA` and `A` Publication:**
   * Route 53 receives an `AAAA` record (`TTL = 60s`) **only** if the IPv6 probe passed, and an `A` record (`TTL = 60s`) **only** if the IPv4 probe passed.

### If Port 443 Is Blocked (`gethelp`)
Even without NAT, most home routers drop unsolicited inbound IPv6 TCP `443` by default in their stateful IPv6 firewall (often returning `ICMPv6 Administratively Prohibited`). If neither IPv6 nor IPv4 is reachable on startup, the client fingerprints your non-PII router model (via gateway UPnP XML or HTTP `<title>`) and asks `scraphost.org/api/v1/gethelp` for a cached step-by-step router guide tailored to `(OS + Router Model + ISP ASN + Failure Mode)`, substituting your local IPv6/IPv4 address locally on your machine so your private LAN details are never stored on the server.

---

## 5. Scoped DNS-01 Let's Encrypt Certificates (Per-Site Keys)

A global wildcard TLS certificate (`*.scraphost.org`) shared across users would mean a central server could decrypt everyone's traffic—and leaking one box would compromise everyone. Instead, **every site gets its own independent Let's Encrypt certificate**:

1. Your client generates a local ECDSA P-256 keypair via pure-Java `acme4j` and starts a Let's Encrypt DNS-01 order for `yoursite.<domain>`.
2. Authenticated with that site's bearer token, your client calls `PUT /api/v1/registrations/<domain>/<sub>/acme-challenge` with the 43-character base64url SHA-256 ACME digest.
3. The server validates the digest format and sets `_acme-challenge.yoursite.<domain>` `TXT` in AWS Route 53—**strictly scoped to your single subdomain** (client boxes never hold AWS credentials).
4. Your client polls Route 53 `GetChange` status via the API until all four AWS authoritative nameservers report `INSYNC` (~10–25 seconds), triggers Let's Encrypt validation, saves `fullchain.pem` and `privkey.pem` atomically to disk, deletes the `TXT` record, and hot-loads the certificate into `DynamicSniKeyManager` with zero downtime.
5. Using **DNS-01** means certificate issuance and renewal work reliably even if your residential ISP blocks inbound TCP port `80`.

---

## 6. Single-Folder Storage, Multi-Site SNI & Serving

ScrapHost uses no external database on the client and no OS keychain lock-in. Everything lives inside one workspace directory you choose:

```text
ScrapHost/
  host-config.json                # API endpoints & port config
  scraphost.log                   # Timestamped network & server diagnostics
  sites/
    alice.oddpages.org/
      site.json                   # Site API token, hashed /_admin login, optional disk quota
      certs/
        acme-account.pem          # Site ACME account keypair
        fullchain.pem             # Let's Encrypt certificate chain
        privkey.pem               # Site TLS private key (PKCS#8)
      content/                    # <-- Actual web root! Drop files right here.
    bob.underdesk.org/
      site.json
      certs/
      content/
```

* **Multi-Site Virtual Hosting via TLS SNI:** During the TLS handshake, `DynamicSniKeyManager` reads the browser's `SNIHostName` and presents the exact certificate for `alice.oddpages.org` or `bob.underdesk.org`, then routes the HTTP request strictly inside that site's jailed `content/` directory.
* **Filesystem Is the Single Source of Truth:** There is no file-index database to drift out of sync. Dropping files into `content/` locally in Explorer/Finder and uploading files remotely via `https://<site>/_admin` read and write the exact same directory. All writes stream to a sibling `.tmp-<uuid>` file first and atomically move into place on completion so half-written uploads are never served.
* **Visitor Serving & Video Streaming:**
  * If `index.html` exists in a folder, it is served as-is.
  * If `index.html` is absent, ScrapHost renders a clean directory **Auto-Index**—or, if `_blog.json` is present ("Create Blog"), renders plain `.md` Markdown posts using the visible `_template.html` and `style.css` in that folder while keeping `rss.xml` on disk up to date.
  * All static media files support RFC 9110 **HTTP `Range` (`206 Partial Content`)** streaming directly from `FileChannel` in 64 KB chunks, so multi-gigabyte video and audio files scrub smoothly in desktop and mobile browsers without buffering in RAM.
* **Remote Friend `/_admin` Onboarding:** Clicking **Copy Friend Invite Link** generates a single-use token (`https://<site>/_admin/claim?token=...`) over HTTPS port `443`. Your friend sets their own password (hashed with 210,000-iteration `PBKDF2-HMAC-SHA256` in `site.json`), receives a `SameSite=Strict; HttpOnly; Secure` session cookie scoped strictly to their subdomain, and gets drag-and-drop uploads + an in-browser text/HTML/Markdown editor jailed to their `content/` folder.

---

## 7. Recovery Codes & Honest Uptime

* **Recovery Codes:** When you claim a subdomain, the server returns a one-time recovery code (`SCRAP-XXXX-XXXX-XXXX-XXXX`) and stores only its SHA-256 hash in SQLite (alongside an append-only event log of IP updates and ephemeral per-process `boot_id`s to warn you if you accidentally leave two copies of the same folder running on two computers). If your hard drive dies without a backup, entering your recovery code on a new machine rotates the site token and reclaims your subdomain.
* **Honest Uptime:** When your desktop reboots for OS updates or your power blinks, your site is offline for two minutes until ScrapHost starts back up in the system tray—just like the 1995 web. A spare workstation under a desk plus one human who notices when it breaks easily delivers ~99.5% uptime without paying monthly rent to a platform.
