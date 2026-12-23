# Privacy

## What visitors and the public internet can see:

ISP and Rough Location: Your site's DNS record points directly to your home connection's public IPv6 (and, when available, IPv4) address. Public IP databases typically map residential IPs to your ISP and general city or region, not your physical street address or subscriber identity.

Public Domain Names: Every site receives a free Let's Encrypt TLS certificate. Because all TLS certificates are recorded in public Certificate Transparency logs, your chosen subdomain name and its IP address are publicly discoverable as soon as the site is created—even before you share the link.

Shared Network & Co-Hosted Sites: Multiple sites hosted on the same computer share the same public IP address, meaning anyone who looks up their DNS records can tell they are hosted in the same place. Likewise, devices on your home network generally share the same IPv6 network prefix (/64) or public IPv4 address when browsing the web, so external services that log visitor IPs could potentially correlate outbound browsing from your home network with your self-hosted domain.

Scoped Firewall Access: Opening port 443 in your router firewall (manually or via UPnP) allows inbound HTTPS web traffic only on TCP port 443 to your host machine. It does not expose other ports on that computer or other devices on your home Wi-Fi.

## What the ScrapHost service sees:

DNS & Port Testing: To keep your subdomain pointed at your machine and verify reachability, the coordination server stores your subdomain registration, public IP address updates, and a hashed recovery code. Your site files, passwords, and TLS private keys stay strictly on your own computer.

Router & ISP Setup Guides: If inbound connections are blocked and you request setup instructions, the app checks your router brand/model, operating system, ISP network number (ASN), and connection status to generate tailored firewall steps. Local network placeholders (like your machine's address and router login URL) are filled in locally on your device rather than stored in troubleshooting guides.
