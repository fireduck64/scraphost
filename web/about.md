# About ScrapHost & Abuse Policy

## Who I am

My name is Joseph Gleason aka Fireduck.  In the 1990s I was in high school and worked at a BBS that was turning into an Internet Service provider.  At the same time I was running (with some friends) a Web and Shell account hosting company [Tasam](http://tasam.com/).  Then I went to Virginia Tech, participated in programming competitions (ACM ICPC) and got my degree in Computer Science.  In 2009 I came out to Seattle to work for Amazon in AWS.  My team there was responsible for SQS and SNS.  Around that time I got interested in cryptocurrencies.  I authored a few open source projects in that space.  After that I went to Google as an SRE for 5 years.  Since then I’ve been working at a variety of mostly smaller companies while continuing on various open source things.  In short, I’ve been doing internet and hosting things on it for a long time.  I’ve also played a lot of [Factorio](https://bulk.1209k.com/factorio/).
[github - fireduck64](https://github.com/fireduck64)
[github - snowblossom](https://github.com/snowblossomcoin)

## Why This Is Free

Because I believe in it and it costs next to nothing.  It is correct to question when something is free.  The domains cost about $10-15/yr, the Route 53 DNS hosting costs $0.50/domain/month, that totals to about $140/yr.  I can tank that DPS.  The hosting for the server components is a virtual machine on hardware I already have.  I am self-hosting it.

## Open Source & Issue Tracker

Both the ScrapHost desktop/headless client and the `scraphost.org` coordination server are open-source software:

* **Source Code & Bug Reports:** [github.com/fireduck64/scraphost](https://github.com/fireduck64/scraphost)
* **Technical Architecture:** [How It Works](/how-it-works)

## Costs & Expectations

* **What `scraphost.org` provides:** Free Dynamic DNS subdomains across a pool of community domains (`scraphost.org`, `oddpages.org`, `underdesk.org`, `feralweb.org`, `homepublish.org`, `huthost.com`, `selfhost.wtf`, `crawler.garden`), external port-443 reachability verification, scoped DNS-01 ACME `_acme-challenge` `TXT` updates for Let's Encrypt, and router port-opening guides.
* **Honest SLA:** Your website runs on *your* computer in *your* house (or your friend's house). When your machine reboots for updates or loses power, your site is offline until it comes back up. Back up your ScrapHost workspace folder periodically—it contains your files, certificates, and site tokens in one place.

## Dynamic DNS & Subdomain Abuse Policy

ScrapHost is a **Dynamic DNS naming service**, not a hosting provider, proxy, or CDN. `scraphost.org` never stores, caches, or transmits user site content; querying DNS (`dig AAAA` / `dig A`) on any subdomain shows the actual end-user IP address and ISP serving that site directly.

We have zero tolerance for phishing, malware distribution, or illegal abuse of our domain pool:
* Automated keyword filters, per-network rate limits, and live port-443 ownership probes block bulk abuse at registration.
* To report an abusive subdomain on any ScrapHost-operated domain, email **`{{ABUSE_EMAIL}}`** with the full subdomain URL and description. Confirmed abusive subdomains are immediately tombstoned and removed from DNS.
