# How to Complain to Your ISP About IPv6

## No IPv6? How to Check Your ISP (and Ask for It)

Self-hosting from home is much easier with **IPv6**, which gives your computer a direct public address on the internet—even when your internet provider puts traditional IPv4 connections behind shared carrier-grade NAT (CGNAT) that blocks incoming traffic.

If you don't have a working IPv6 connection yet, run through these three steps.

### 1. Run the Help Desk Test (and Check Your Router)
Open **[Test-IPv6 Help Desk Mode](https://test-ipv6.com/helpdesk)**. Unlike a standard connection test, this page generates a plain-English summary and a short diagnostic code specifically designed to be read or pasted to ISP customer support.

* **Check your router first:** Quite a few internet providers already supply IPv6 to the home, while older or third-party Wi-Fi routers leave it switched off by default. Log into your router's admin page and check the **Internet**, **WAN**, or **IPv6** section to see if IPv6 just needs to be turned on.

### 2. Check the ISP IPv6 "Wall of Shame"
Look up your provider on the **[ISP IPv6 Support Database](https://ispdb.ev6.net/wall-of-shame)**. This community-maintained tracker lists how different providers handle IPv6 and highlights holdouts that still leave customers stuck on IPv4-only connections. It's a quick way to confirm whether the limitation is on your ISP's end before spending time on hold—and you can submit your provider if they aren't listed yet.

### 3. Contact Your ISP (What to Say)
First-level support reps typically aren't trained on IPv6 and often mistake it for a request to buy a paid "business static IP" add-on. You'll usually get much further by mentioning CGNAT, sharing your Help Desk test result, and asking for the ticket to go to **Tier 2 or Network Engineering**.

You can copy and paste this into your ISP's support chat or ticket form:

> Hi, I need to accept direct incoming connections on my home internet line, which doesn't work over shared IPv4 (CGNAT) without IPv6. My diagnostic test at https://test-ipv6.com/helpdesk shows no IPv6 connectivity on my line (Result: `[paste your Help Desk summary/code here]`).
>
> Can you check whether native IPv6 is available in my area or needs to be enabled on my account or modem? If native IPv6 isn't deployed in my area yet, please escalate or log this with Tier 2 / Network Engineering as a customer request for IPv6 support.

## What to Check Before Calling Support

1. **Run ScrapHost's startup network check** (and click **Open Log File** if it fails).
   * If `v6.whoami` succeeds and the port test reports **`ICMPv6 Administratively Prohibited`** or **`TIMEOUT`**, your ISP's IPv6 routing actually works! You only need to allow inbound TCP port `443` to your computer's permanent IPv6 address in your home router's IPv6 Firewall settings (ScrapHost displays a guide for your detected router).
   * If `v6.whoami` is **`unreachable`** (no global `2000::/3` IPv6 address on your computer), first check your router's **WAN / Internet → IPv6** page and make sure **DHCPv6 Prefix Delegation (DHCPv6-PD) / SLAAC** is turned on.
2. **If IPv6 is enabled on your router and still broken or unrouted:**
   * Call or open a ticket with your ISP's technical support and ask specifically for **working native IPv6 with DHCPv6 Prefix Delegation** (name the exact symptom: e.g., *"my router receives no DHCPv6-PD prefix"* or *"my delegated `/56` prefix is not routed from outside your ASN"*).
   * If a friend on another ISP can't reach your IPv6-hosted site because *their* ISP still hasn't enabled IPv6 in 2026, tell them to complain to theirs too—reach on an open internet works both ways.
