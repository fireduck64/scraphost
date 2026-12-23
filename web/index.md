# ScrapHost — Turn Your Computer Into Your Own Web Publisher

**ScrapHost** is an open-source, IPv6-first self-hosting application for artists, writers, makers, and the one technical friend hosting websites for a friend group.

Drop photos, videos, HTML pages, or Markdown blog posts into a plain folder on your Windows, macOS, or Linux machine—ScrapHost claims a free subdomain, manages Dynamic DNS, obtains a real Let's Encrypt TLS certificate, and serves your site directly from your own internet connection over HTTPS.

{{DOWNLOADS}}

## What Makes ScrapHost Different

* **No middleman in your traffic:** ScrapHost is **not** a tunnel, CDN, or cloud host. Visitors connect end-to-end over HTTPS directly from their browser to port `443` on your machine.
* **Your identity is just a folder:** Keys, TLS certificates, configuration, and site files live in a single directory on disk. Backing up is copying a folder; migrating to a new computer is moving a folder (or entering your site's recovery code).
* **Host sites for your less-technical friends:** One machine can serve multiple sites and domains at once via TLS SNI. Create a site for a friend (`april.oddpages.org`, `dave.underdesk.org`, `zine.feralweb.org`, `kiln.selfhost.wtf`), send them a one-time `/_admin` setup link, and they can upload files, stream videos, or write Markdown blog posts with RSS straight from their browser.
* **Zero hidden CMS magic:** What sits inside `sites/<your-site>/content/` on disk is literally your website. Drop an `index.html`, drop raw media files for an automatic directory gallery with HTTP `Range` video streaming, or click **Create Blog** to use plain `.md` files and `rss.xml`.

## Read More

* **[How It Works (Full Technical Breakdown)](/how-it-works)** — Every socket, probe, DNS record, and TLS handshake explained plainly with zero marketing hand-waving.
* **[Why Self-Host?](/why-self-host)** — How the internet drifted from peer-to-peer publishing into a handful of corporate platforms, and how gigabit residential connections + IPv6 bring small servers back.
* **[How to Complain to Your ISP About IPv6](/complain-about-ipv6)** — Why broken ISP IPv6 stays broken until customers make noise, and what to ask for.
* **[Privacy & Threat Model](/privacy)** — Exactly what the public internet, Certificate Transparency logs, and `scraphost.org` can (and cannot) see when you host from home.
* **[About, Source Code & Abuse Policy](/about)** — Open-source repository, expectations, and how to report subdomain abuse.
