/**
 * Simple Cat Static Data Module (Dictionary, Categories, Aliases, Contextual Quips, Guided Tour Routes, Arcade Threat Specs)
 * Extracted from simple_cat.js; must be loaded before simple_cat.js.
 */
(function () {
    'use strict';

    const DICTIONARY_CATEGORIES = [
        { id: 'all', label: 'All Topics' },
        { id: 'email', label: 'Email & Spoofing' },
        { id: 'dns', label: 'DNS & Takeovers' },
        { id: 'web', label: 'Web & Threat Intel' },
        { id: 'agency', label: 'Agency & CI/CD' }
    ];

    const DICTIONARY_ALIASES = {
        'takeover': 'cname',
        'takeovers': 'cname',
        'dangling': 'cname',
        'subdomains': 'subdomain',
        'subdomain_hijack': 'subdomain',
        'hijack': 'subdomain',
        'hijacking': 'subdomain',
        'mail': 'mx',
        'email': 'dmarc',
        'spoofing': 'dmarc',
        'retainer': 'audit',
        'reports': 'audit',
        'nullmx': 'null_mx',
        'null-mx': 'null_mx',
        'rfc7505': 'null_mx',
        'permerror': 'spf_permerror',
        'spf-permerror': 'spf_permerror',
        'spf_limit': 'spf_permerror',
        'mta-sts': 'mta_sts',
        'mtasts': 'mta_sts',
        'owasp': 'headers',
        'cisa': 'kev',
        'cve': 'kev'
    };

    const DICTIONARY = {
        dmarc: {
            shortLabel: "DMARC",
            icon: "🛡️",
            accent: "emerald",
            category: "email",
            featured: true,
            keywords: ["spoofing", "phishing", "fake invoice", "imposter", "ceo fraud", "p=reject", "p=quarantine", "p=none", "deliverability", "spam"],
            title: "DMARC: The VIP Bouncer",
            tag: "EMAIL SPOOFING SHIELD",
            acronym: "Domain-based Message Authentication, Reporting, and Conformance",
            acronymBreakdown: [
                { term: "Domain-based", meaning: "Tied directly to your actual web address (e.g. youragency.com)." },
                { term: "Message Authentication", meaning: "Proving an email really came from you, not an imposter sitting in a basement." },
                { term: "Reporting", meaning: "Sending you daily secret notes about anyone on earth who tried to send fake mail with your name." },
                { term: "Conformance", meaning: "Giving strict orders to Gmail and Outlook: 'If an email fails our test, throw it in the trash!'" }
            ],
            analogy: "Imagine you own a high-end luxury nightclub. Anyone can buy a $2 nametag that says 'STAFF: YOUR COMPANY' and try to walk through the front door. Without DMARC, Gmail and Apple Mail let them right inside to talk to your clients! With DMARC configured to 'p=reject', you have an 8-foot-tall bouncer at the door who checks their ID against your official guest list. If they're fake, the bouncer tackles them and throws them in the alley.",
            walletRisk: "Without DMARC, scammers can send fake billing invoices or wire requests directly from 'ceo@{{domain}}'. When a client wires $50,000 to a criminal because the email looked 100% genuine, your agency takes the blame and loses the client forever.",
            howToFix: "It takes 2 minutes: Add a single TXT record at _dmarc.{{domain}} inside your DNS provider (Cloudflare, GoDaddy, Namecheap) with 'v=DMARC1; p=reject; rua=mailto:dmarc@{{domain}}'. Orbit scans this daily to make sure your bouncer never falls asleep.",
            fixTemplate: "_dmarc.{{domain}} TXT \"v=DMARC1; p=reject; rua=mailto:dmarc@{{domain}}; adkim=s; aspf=s\"",
            clientPitch: "Quick security update for {{domain}}: right now anyone on the internet can send fake emails pretending to be your team because DMARC is not enforced. Adding one DNS record puts a strict bouncer at the door so Gmail and Outlook block forged invoices automatically."
        },
        spf: {
            shortLabel: "SPF",
            icon: "📋",
            accent: "cyan",
            category: "email",
            featured: true,
            keywords: ["guest list", "mail sender", "spam folder", "junk mail", "google workspace", "mailchimp", "txt record", "deliverability"],
            title: "SPF: The VIP Guest List",
            tag: "MAIL SENDER VERIFICATION",
            acronym: "Sender Policy Framework",
            acronymBreakdown: [
                { term: "Sender", meaning: "The person or company sending the email." },
                { term: "Policy", meaning: "Your official house rules on who is authorized." },
                { term: "Framework", meaning: "The universal agreement that all mail servers worldwide follow." }
            ],
            analogy: "Think of SPF as the official VIP guest list posted outside your venue. You tell Google, Microsoft, and Yahoo: 'Only these approved computer servers (e.g. Google Workspace, Mailchimp, and our website server) are allowed to speak for us.' When an email arrives at a client's inbox, their server checks your public guest list. If the sending computer isn't on the list, the email gets tossed into the spam dumpster.",
            walletRisk: "If your SPF is missing or has a typo, Google and Yahoo will mark even your REAL client proposals and invoice emails as spam. Your emails vanish into junk folders, deals stall, and clients wonder why you stopped replying.",
            howToFix: "Add a single TXT record at the apex of {{domain}}: 'v=spf1 include:_spf.google.com ~all' (or your active mail provider). Orbit inspects your SPF records across all client domains to ensure your guest list never breaks.",
            fixTemplate: "{{domain}} TXT \"v=spf1 include:_spf.google.com ~all\"",
            clientPitch: "Quick deliverability note for {{domain}}: SPF is the public guest list telling Gmail and Outlook which mail servers are authorized to send for your brand. Keeping it clean stops real client proposals and invoices from landing in spam."
        },
        dkim: {
            shortLabel: "DKIM",
            icon: "🔏",
            accent: "emerald",
            category: "email",
            featured: true,
            keywords: ["wax seal", "signature", "tampering", "bulk sender", "cryptographic", "google 2024", "selector"],
            title: "DKIM: The Royal Wax Seal",
            tag: "CRYPTOGRAPHIC SEAL",
            acronym: "DomainKeys Identified Mail",
            acronymBreakdown: [
                { term: "DomainKeys", meaning: "A unique digital cryptographic key registered to your domain." },
                { term: "Identified Mail", meaning: "Proof that the email wasn't opened, changed, or forged on its journey." }
            ],
            analogy: "Back in medieval times, kings stamped hot red wax with their signet ring onto every envelope. If an enemy spy intercepted the messenger and altered the king's orders, the wax seal would shatter! DKIM is a digital wax seal. When your server sends an email, it stamps it with a secret mathematical code. The recipient's mail provider checks the seal. If anyone tampered with a single word or link in transit, the seal breaks and the email is rejected.",
            walletRisk: "Along with SPF and DMARC, DKIM is the third leg of the email deliverability stool. Missing DKIM means failing Google's 2024+ bulk sender authentication rules, leading to spam-folder placement or rejected mail across major consumer inboxes.",
            howToFix: "Click 'Generate DKIM' inside Google Workspace or Microsoft 365 for {{domain}}, then paste the generated TXT or CNAME record into your DNS provider.",
            fixTemplate: "google._domainkey.{{domain}} TXT \"v=DKIM1; k=rsa; p=<YOUR_PUBLIC_KEY>\"",
            clientPitch: "For {{domain}}, DKIM acts like a cryptographic wax seal on every outgoing email so receiving mail servers know nobody altered links or payment details in transit. It is also required for reliable inbox placement with Gmail and Yahoo."
        },
        dns: {
            shortLabel: "DNS",
            icon: "🛰️",
            accent: "emerald",
            category: "dns",
            featured: true,
            keywords: ["phonebook", "radar scout", "records", "nameserver", "zone", "port 53", "shadow it", "ip address"],
            title: "DNS: The Internet's Phonebook",
            tag: "PERIMETER ROUTING LAYER",
            acronym: "Domain Name System",
            acronymBreakdown: [
                { term: "Domain Name", meaning: "The human-friendly web address clients type into a browser (e.g. yourclient.com)." },
                { term: "System", meaning: "The distributed global phonebook translating names into server IPs, mail gateways, and SaaS pointers." }
            ],
            analogy: "Think of DNS as the master directory board in the lobby of a giant office tower. Every time a customer visits your site or sends an email, their device reads that lobby board to find which floor holds your storefront, your inbox, and your promo pages. If old tenant signs are left on the board after a campaign shuts down, visitors can get sent straight to the wrong suite.",
            walletRisk: "Every external perimeter failure starts in DNS: dangling campaign pointers, broken mail routing, shadow staging sites, and unauthenticated sender records. One stale DNS line can quietly hand an attacker a trusted address on {{domain}}.",
            howToFix: "Inventory every active A, AAAA, CNAME, MX, and TXT record on {{domain}} quarterly, remove retired campaign subdomains immediately, and monitor root zone changes passively via RFC 8484 DoH.",
            fixTemplate: "; Audit active records on {{domain}} (A, CNAME, MX, TXT) and purge retired SaaS pointers",
            clientPitch: "Think of DNS on {{domain}} as your brand's public directory board telling browsers where your website, checkout, and email live. We audit those records passively each month so stale campaign links and misrouted mail never slip through."
        },
        dnssec: {
            shortLabel: "DNSSEC",
            icon: "📜",
            accent: "cyan",
            category: "dns",
            featured: true,
            keywords: ["notary", "cache poisoning", "coffee shop wifi", "ds record", "tamper-proof", "checkout hijack"],
            title: "DNSSEC: The Certified Notary",
            tag: "TAMPER-PROOF DNS ROUTING",
            acronym: "Domain Name System Security Extensions",
            acronymBreakdown: [
                { term: "Domain Name System (DNS)", meaning: "The global internet phonebook mapping domain names into computer IP numbers." },
                { term: "Security", meaning: "Cryptographic mathematical proof that lookup records were not forged or altered." },
                { term: "Extensions", meaning: "Modern upgrade layers added to legacy 1980s internet routing protocols." }
            ],
            analogy: "Imagine an impostor sneaks into the telephone company and replaces the phone number of Chase Bank with their own burner phone. When you dial Chase, the impostor answers and asks for your PIN! That is 'DNS Cache Poisoning'. Standard DNS lookups have zero signatures. DNSSEC is like having a licensed government notary stamp an embossed holographic seal onto every page of the phonebook. If a hacker tries to reroute your visitors to a clone website, the browser spots the missing seal and instantly refuses to load.",
            walletRisk: "Attackers poison DNS caches at coffee shops or ISPs to redirect {{domain}} checkout traffic to a replica phishing site. Customers enter credit cards, funds vanish, and your client faces severe fraud chargebacks, credential theft, and lasting brand damage.",
            howToFix: "It takes 2 minutes: Log into your domain registrar for {{domain}} (Cloudflare, GoDaddy, Namecheap) and click 'Enable DNSSEC'. The registrar generates a DS record that links with your parent registry (.com / .io). Orbit scans your DS record status daily.",
            fixTemplate: "; Enable DNSSEC in your registrar for {{domain}} and publish the DS record to the parent zone",
            clientPitch: "Enabling DNSSEC on {{domain}} puts a tamper-proof notary seal on your domain's lookup records. Even on hostile airport or coffee-shop Wi-Fi, attackers cannot silently redirect your visitors to a fake clone site."
        },
        cname: {
            shortLabel: "CNAME",
            icon: "🏷️",
            accent: "emerald",
            category: "dns",
            featured: true,
            keywords: ["dangling", "abandoned locker", "shopify", "webflow", "unbounce", "github pages", "aws s3", "heroku", "takeover"],
            title: "Dangling CNAME: The Abandoned Locker",
            tag: "SUBDOMAIN TAKEOVER",
            acronym: "Canonical Name (CNAME) Pointer",
            acronymBreakdown: [
                { term: "Canonical Name (CNAME)", meaning: "A forwarding address in the internet's phonebook (e.g., 'shop.mybrand.com points to stores.shopify.com')." },
                { term: "Dangling", meaning: "The forwarding address points to an old account or service that was deleted or cancelled." },
                { term: "Takeover", meaning: "A bad guy claims that empty slot and takes complete control of your official website address." }
            ],
            analogy: "Imagine you rented Locker #42 at the train station and put a forwarding notice: 'All my packages should go to Locker #42.' Later, you stop paying for the locker and walk away, but forget to remove the forwarding notice! A hacker walks by, pays $5 to rent Locker #42, and now all your incoming packages and secret letters go straight into their hands. On the web, if your DNS points 'promo.{{domain}}' to an old cancelled Shopify or Unbounce page, an attacker can register that exact name in 30 seconds and control your client's official domain!",
            walletRisk: "Attackers use hijacked subdomains on {{domain}} to put up fake credit card checkout forms, spread malware, or post illicit content on your client's trusted domain. It can trigger Google Safe Browsing blacklists and destroy an agency's retainer relationship overnight.",
            howToFix: "Regularly audit all DNS records on {{domain}}. If a SaaS service (Unbounce, Webflow, Shopify, GitHub) is no longer active, immediately delete the CNAME pointer from DNS. Orbit checks 52 provider signatures across 76 CNAME fingerprints to flag dangling pointers automatically.",
            fixTemplate: "; Remove orphaned CNAME record pointing to retired SaaS host on {{domain}} BEFORE deleting the SaaS tenant",
            clientPitch: "We caught a dangling DNS forwarding pointer on {{domain}} that still aims at a retired third-party service. Deleting that leftover record takes two minutes and prevents an outsider from claiming that subdomain under your brand name."
        },
        subdomain: {
            shortLabel: "Subdomain",
            icon: "🏚️",
            accent: "purple",
            category: "dns",
            featured: true,
            keywords: ["squatter", "guest house", "staging", "cookies", "sso", "hijack", "orphaned", "delegation"],
            title: "Subdomain Hijacking: The Guest House Squatter",
            tag: "UNAUTHORIZED DOMAIN ANNEXATION",
            acronym: "Subdomain Takeover via Orphaned DNS Delegation",
            acronymBreakdown: [
                { term: "Subdomain", meaning: "A prefix off your main domain (e.g., 'vip.yourclient.com' or 'beta.agency.com')." },
                { term: "Hijacking", meaning: "An unauthorized party seizing complete operational control of that address." },
                { term: "Takeover", meaning: "Serving malicious code, cookies, or forms directly under your client's trusted SSL padlock." }
            ],
            analogy: "Imagine you built a luxury guest house on your property, put a key under the mat, and rented it to a tenant on Airbnb. Six months later, the tenant moves out, but you never change the locks or take down the listing! A squatter moves into your guest house, throws wild parties, sells counterfeit goods on your lawn, and tells the neighbors they are your business partner. Because the guest house sits on your official land, everyone trusts them! In web security, if an old DNS record points to a deleted Webflow, AWS S3 bucket, Shopify store, or GitHub Page, an attacker can claim that bucket for $0 and host phishing attacks directly under your client's URL.",
            walletRisk: "Because hijacked subdomains inherit root domain cookies and carry the trusted SSL certificate for {{domain}}, attackers steal authentication tokens, bypass Single Sign-On (SSO), and launch spear-phishing campaigns that bypass corporate spam filters.",
            howToFix: "Audit all DNS records quarterly or use continuous automated monitoring. When tearing down a landing page, marketing campaign, or staging site on {{domain}}, delete the DNS CNAME record FIRST before deleting the cloud account. Orbit checks 52 provider signatures across 76 CNAME fingerprints automatically.",
            fixTemplate: "; Delete stale subdomain DNS record on {{domain}} first, then decommission the cloud target",
            clientPitch: "A forgotten staging or promo subdomain on {{domain}} acts like an unlocked guest house on your property. Cleaning up retired subdomains prevents squatters from hosting fake login pages under your official padlock."
        },
        doh: {
            shortLabel: "DoH",
            icon: "🤫",
            accent: "cyan",
            category: "dns",
            featured: false,
            keywords: ["rfc 8484", "secret envelope", "privacy", "encrypted dns", "isp", "zero-knowledge", "passive"],
            title: "DoH: The Secret Envelope",
            tag: "ENCRYPTED RESOLUTION",
            acronym: "DNS-over-HTTPS (RFC 8484)",
            acronymBreakdown: [
                { term: "DNS (Domain Name System)", meaning: "The internet's phonebook that translates names like 'google.com' into numeric computer IP addresses." },
                { term: "over-HTTPS", meaning: "Sending phonebook lookups inside an encrypted, tamper-proof envelope." }
            ],
            analogy: "Standard DNS is like standing in the middle of a crowded mall and shouting: 'Hey operator, what is the address for my secret doctor?!' Everyone in the mall hears who you are looking for—including your Internet Service Provider (ISP), coffee shop snoopers, and network observers. DoH writes your query on a card, seals it in an armored lockbox, and hands it directly to a trusted provider like Cloudflare or Google. Orbit runs DoH 100% inside your browser so you can scan client domains without our servers ever logging your lookups.",
            walletRisk: "Plaintext DNS allows rogue WiFi routers or malicious ISPs to redirect your visitors to clone phishing sites without anyone noticing.",
            howToFix: "Modern browsers (Chrome, Firefox, Safari) support DoH natively. Orbit uses RFC 8484 DoH endpoints to conduct passive, zero-server perimeter reconnaissance on {{domain}} with zero privacy leakage.",
            fixTemplate: "GET https://cloudflare-dns.com/dns-query?name={{domain}}&type=TXT (Accept: application/dns-json)",
            clientPitch: "Orbit audits {{domain}} passively using encrypted DNS-over-HTTPS directly inside the browser. Zero intrusive port scans touch your live website, and no client domain lists are stored on third-party servers."
        },
        mx: {
            shortLabel: "MX",
            icon: "📬",
            accent: "purple",
            category: "email",
            featured: true,
            keywords: ["post office", "inbound mail", "bounced email", "mailroom", "google workspace", "microsoft 365", "routing"],
            title: "MX Records: The Official Post Office Box",
            tag: "MAIL ROUTING ARCHITECTURE",
            acronym: "Mail Exchange (MX) DNS Resource Record",
            acronymBreakdown: [
                { term: "Mail", meaning: "All incoming client messages, contract proposals, invoices, and password reset codes." },
                { term: "Exchange", meaning: "The physical or cloud server designated to accept and process incoming mail." },
                { term: "Record", meaning: "The verified priority entry in your domain's public DNS database." }
            ],
            analogy: "Think of your domain as a company headquarters. An MX record is the official sign in the front lobby telling the postman: 'Deliver all incoming mail to Mailroom #3 (Google Workspace) on the 4th floor.' If your MX record has a typo, the postman dumps all your mail on the street or returns it to sender. Worse, if an old abandoned MX record from a cancelled email provider lingers in your DNS, malicious actors can hijack that abandoned inbox and read your private client emails!",
            walletRisk: "Misconfigured or dangling MX records on {{domain}} cause incoming client leads, contracts, and urgent support tickets to bounce. Even worse, dangling mail servers allow attackers to receive password reset links for agency admin accounts.",
            howToFix: "Ensure {{domain}} has exactly one authoritative mail provider configured (e.g. Google Workspace or Microsoft 365) and delete all orphaned legacy mail server pointers. If the domain sends NO mail, configure an RFC 7505 Null-MX record ('0 .').",
            fixTemplate: "{{domain}} MX 1 SMTP.GOOGLE.COM.",
            clientPitch: "MX records on {{domain}} act like your company's official mailroom sign. Keeping only your active mail provider listed prevents bounced client leads and shuts down abandoned mail gateways."
        },
        null_mx: {
            shortLabel: "Null-MX",
            icon: "🚫",
            accent: "purple",
            category: "email",
            featured: false,
            keywords: ["rfc 7505", "no mail", "parked domain", "static site", "github pages", "spoof defense", "0 ."],
            title: "Null-MX: The 'No Mail Here' Sign",
            tag: "NON-MAIL DOMAIN HARDENING",
            acronym: "RFC 7505 Null Mail Exchange Record (MX 0 .)",
            acronymBreakdown: [
                { term: "Null (0 .)", meaning: "A priority-0 MX record pointing to a single root dot, explicitly saying zero mail servers exist." },
                { term: "RFC 7505", meaning: "The internet standard telling mail servers worldwide not to guess or fall back to your web server." }
            ],
            analogy: "Imagine you own a billboard lot or a static brochure booth with no mailbox. Without a sign saying 'NO MAIL ACCEPTED HERE', postal workers might shove letters under the front door (RFC 5321 web host fallback) or scammers might abuse the address. A Null-MX record bolts a clear 'NO MAIL DELIVERED HERE' plaque onto the gate so every mail server on earth immediately rejects misdirected or spoofed mail.",
            walletRisk: "For parked domains, brand-protection domains, or static promo hosts like {{domain}}, leaving MX blank lets senders attempt fallback delivery to your apex web IP and makes lookalike spoofing harder for filters to classify cleanly.",
            howToFix: "For any domain that never receives email, publish one MX record on {{domain}} with priority 0 and target '.' alongside a restrictive SPF ('v=spf1 -all') and DMARC ('v=DMARC1; p=reject').",
            fixTemplate: "{{domain}} MX 0 .\n{{domain}} TXT \"v=spf1 -all\"",
            clientPitch: "Because {{domain}} is a web-only domain that never receives email, publishing a Null-MX record tells every mail server on the internet not to accept or route mail for it, closing a classic brand-spoofing gap."
        },
        spf_permerror: {
            shortLabel: "SPF Limit",
            icon: "⚠️",
            accent: "amber",
            category: "email",
            featured: false,
            keywords: ["10 lookups", "permerror", "rfc 7208", "too many includes", "broken spf", "hubspot", "salesforce", "klaviyo"],
            title: "SPF PermError: The 10-Lookup Meltdown",
            tag: "RFC 7208 LOOKUP CEILING",
            acronym: "SPF Permanent Error (>10 Recursive DNS Lookups)",
            acronymBreakdown: [
                { term: "10-Lookup Limit", meaning: "RFC 7208 caps how many nested 'include:' chains a receiving mail server will follow to prevent DoS loops." },
                { term: "PermError", meaning: "The hard failure returned the instant your SPF chain hits 11+ lookups, voiding your entire guest list." }
            ],
            analogy: "Picture your VIP guest list saying: 'Check Google's list, which tells you to check Mailchimp's list, which tells you to check HubSpot, Zendesk, and Salesforce.' Gmail's bouncer has a strict rule: 'I will only flip through 10 pages of sub-lists.' On page 11, the bouncer throws the entire clipboard in the air, declares a PermError, and treats your legitimate emails as unverified.",
            walletRisk: "Marketing agencies stack tools fast (Workspace + Klaviyo + HubSpot + Zendesk + Shopify). Crossing 10 recursive lookups on {{domain}} silently breaks SPF for EVERY sender at once, tanking deliverability on invoices and campaigns.",
            howToFix: "Audit your recursive SPF tree on {{domain}} in Orbit's Email Auth tab. Remove retired marketing tools from your SPF TXT record, consolidate subdomains for bulk senders, or flatten static IP ranges so total lookups stay at or below 10.",
            fixTemplate: "; Prune retired include: entries on {{domain}} until recursive RFC 7208 lookups <= 10",
            clientPitch: "Your SPF record on {{domain}} has crossed the 10-lookup technical ceiling after adding multiple marketing tools. Pruning retired senders brings it back under the limit so Gmail and Outlook stop failing legitimate mail."
        },
        hsts: {
            shortLabel: "HSTS",
            icon: "🔒",
            accent: "emerald",
            category: "web",
            featured: false,
            keywords: ["armored truck", "https", "ssl strip", "public wifi", "preload", "encryption", "cookies"],
            title: "HSTS: The Armored Truck",
            tag: "ENCRYPTED TRANSPORT",
            acronym: "HTTP Strict Transport Security",
            acronymBreakdown: [
                { term: "HTTP", meaning: "The old, unencrypted way websites communicated (plain text in the clear)." },
                { term: "Strict", meaning: "Zero exceptions allowed—no falling back to unsafe connections." },
                { term: "Transport Security", meaning: "Locking down the entire road between the visitor and the web server." }
            ],
            analogy: "Normal websites without HSTS are like driving in an open convertible car. If you log into your account while sitting on public airport or coffee shop WiFi, anyone with a laptop and free software can peek into the car and snatch your passwords and cookies! HSTS tells every browser: 'Never, ever use old unencrypted HTTP. Always put all visitors into a bulletproof armored truck with tinted windows (HTTPS).' Even if someone types http://, the browser forces encrypted https:// before sending a single byte.",
            walletRisk: "Without HSTS on {{domain}}, visitors on public WiFi are vulnerable to 'SSL Strip' attacks where attackers steal session cookies, hijack client accounts, and scrape customer checkout data.",
            howToFix: "Add a single header to your web server or Cloudflare configuration for {{domain}}: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'. Orbit audits your HSTS age and preload status automatically.",
            fixTemplate: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            clientPitch: "HSTS locks {{domain}} onto encrypted HTTPS so browsers refuse insecure connections even on public airport or cafe Wi-Fi, protecting customer logins and checkout sessions."
        },
        csp: {
            shortLabel: "CSP",
            icon: "📜",
            accent: "cyan",
            category: "web",
            featured: false,
            keywords: ["house rules", "magecart", "xss", "skimmer", "checkout", "credit card", "script whitelist"],
            title: "CSP: The House Rules for Code",
            tag: "SCRIPT WHITELISTING",
            acronym: "Content Security Policy",
            acronymBreakdown: [
                { term: "Content", meaning: "All scripts, images, styling sheets, and fonts loaded on your site." },
                { term: "Security Policy", meaning: "The strict whitelist of approved external services allowed to execute code." }
            ],
            analogy: "Imagine hosting a VIP gala and telling the security guards: 'Only people wearing a blue badge and carrying an official card from Google Analytics or Stripe are allowed to enter the kitchen.' That is CSP. If a sneaky cyber thief manages to inject a malicious credit-card skimming script into your comments or checkout page, the browser immediately blocks it because it isn't on your approved list of invited services.",
            walletRisk: "Without CSP on {{domain}}, ecommerce stores are vulnerable to 'Magecart' attacks where invisible scripts siphon credit card numbers directly from checkout fields.",
            howToFix: "Define a Content-Security-Policy header on {{domain}} listing your trusted script sources (e.g. script-src 'self' https://js.stripe.com). Orbit tests your CSP coverage automatically.",
            fixTemplate: "Content-Security-Policy: default-src 'self'; script-src 'self' https://js.stripe.com; object-src 'none'; frame-ancestors 'none'",
            clientPitch: "Content Security Policy sets strict house rules on {{domain}} so browsers only run approved scripts and block injected payment skimmers at checkout."
        },
        headers: {
            shortLabel: "Headers",
            icon: "🔐",
            accent: "emerald",
            category: "web",
            featured: false,
            keywords: ["owasp", "deadbolts", "clickjacking", "nosniff", "x-frame-options", "referrer-policy", "permissions-policy"],
            title: "OWASP Headers: The Digital Deadbolts",
            tag: "SECURITY DIRECTIVES",
            acronym: "Open Web Application Security Project (OWASP) HTTP Headers",
            acronymBreakdown: [
                { term: "OWASP", meaning: "The worldwide non-profit cybersecurity organization that defines the gold standard for web safety." },
                { term: "HTTP Headers", meaning: "Invisible instructions your web server whispers to the browser before showing the page." }
            ],
            analogy: "When someone visits your website, your server whispers a checklist of safety rules to their browser. For example: 'Never allow our site to be placed inside an invisible glass iframe on another site' (stops clickjacking), or 'Don't let sneaky files pretend to be pictures when they are actually executable scripts' (nosniff). Think of OWASP headers as the deadbolts, window latches, and peepholes on your front door. Without them, your house looks fine from the curb, but the windows are unlocked.",
            walletRisk: "Missing security headers on {{domain}} leave ecommerce sites open to clickjacking, cross-site scripting (XSS), and content sniffing.",
            howToFix: "Configure your CDN (Cloudflare Rules) or web server (Nginx/Apache) on {{domain}} to return the core OWASP headers: HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and Content-Security-Policy.",
            fixTemplate: "X-Content-Type-Options: nosniff\nX-Frame-Options: DENY\nReferrer-Policy: strict-origin-when-cross-origin",
            clientPitch: "OWASP security headers act like deadbolts and window latches that {{domain}} sends to every visitor's browser, blocking clickjacking and unsafe content tricks with zero visual change to your site."
        },
        drift: {
            shortLabel: "Drift",
            icon: "📡",
            accent: "purple",
            category: "dns",
            featured: false,
            keywords: ["forgotten promo", "attack surface", "black friday", "decay", "shadow it", "monitoring", "stale"],
            title: "Perimeter Drift: The Forgotten Promo",
            tag: "ATTACK SURFACE DECAY",
            acronym: "DNS & Attack Surface Drift",
            acronymBreakdown: [
                { term: "Perimeter", meaning: "The outer fence of all subdomains, servers, and services your agency manages." },
                { term: "Drift", meaning: "The gradual, unnoticed decay over time as settings age and people forget what was created." }
            ],
            analogy: "Remember that landing page your marketing team spun up two Black Fridays ago for a seasonal contest? The developer created 'blackfriday.{{domain}}'. The holiday ended, the marketing manager switched jobs, and the credit card expired. But the DNS record is STILL pointing out there! Over months and years, your client's web perimeter drifts like an abandoned boat with a loose anchor. Attackers rarely try to kick down the reinforced front door; they find the forgotten basement window.",
            walletRisk: "Forgotten, unmonitored subdomains and legacy staging servers on {{domain}} are one of the most common ways attackers bypass hardened main sites. When one gets hacked, the agency is held responsible.",
            howToFix: "Schedule automated monthly perimeter scans with Orbit Fleet Sentinel. We continuously catalog every subdomain on {{domain}} and alert you the second an unmaintained record appears.",
            fixTemplate: "; Schedule monthly Orbit Fleet diff on {{domain}} to catch new or orphaned DNS entries",
            clientPitch: "Even a perfectly built site drifts over time as promo pages, plugins, and mail tools change. Monthly perimeter monitoring on {{domain}} catches forgotten links before attackers find them."
        },
        bimi: {
            shortLabel: "BIMI",
            icon: "✅",
            accent: "cyan",
            category: "email",
            featured: false,
            keywords: ["verified badge", "logo in gmail", "apple mail", "checkmark", "svg", "brand trust", "vmc"],
            title: "BIMI: The Verified Checkmark",
            tag: "INBOX TRUST BADGE",
            acronym: "Brand Indicators for Message Identification",
            acronymBreakdown: [
                { term: "Brand Indicators", meaning: "Your official, verified vector company logo (SVG)." },
                { term: "Message Identification", meaning: "Proof that your brand genuinely sent the email." }
            ],
            analogy: "Ever notice how official emails from CNN, Apple, or Chase have their crisp company logo displayed right next to the subject line in Gmail and Apple Mail? That's BIMI! It's like a verified checkmark, but right inside your client's email inbox. To earn it, you must first have enforced DMARC and SPF policies.",
            walletRisk: "Without BIMI, emails from {{domain}} show a generic grey circle letter. With BIMI, your verified brand logo appears beside your messages, reinforcing trust when sending proposals and invoices.",
            howToFix: "First, enforce DMARC on {{domain}} with 'p=quarantine' or 'p=reject'. Next, host an SVG Tiny P/S logo and add a DNS TXT record for 'default._bimi.{{domain}}'.",
            fixTemplate: "default._bimi.{{domain}} TXT \"v=BIMI1; l=https://{{domain}}/assets/logo.svg; a=\"",
            clientPitch: "Once DMARC is locked down on {{domain}}, BIMI lets your official company logo appear right beside your emails in Gmail and Apple Mail so clients recognize real messages immediately."
        },
        mta_sts: {
            shortLabel: "MTA-STS",
            icon: "🚇",
            accent: "emerald",
            category: "email",
            featured: false,
            keywords: ["tunnel shield", "starttls", "rfc 8461", "wiretap", "downgrade", "mail encryption", "contracts"],
            title: "MTA-STS: The Tunnel Shield",
            tag: "ENCRYPTED ROUTE",
            acronym: "Mail Transfer Agent Strict Transport Security (RFC 8461)",
            acronymBreakdown: [
                { term: "Mail Transfer Agent (MTA)", meaning: "The big server computers that pass emails across the internet." },
                { term: "Strict Transport Security", meaning: "Forcing bulletproof encryption between mail providers." }
            ],
            analogy: "When an email leaves your Google server to travel to your client's Microsoft Outlook server, it passes through internet routers. Without MTA-STS, a rogue actor could trick the servers into downgrading to unencrypted text (STARTTLS stripping) and eavesdrop on private contracts. MTA-STS guarantees that the entire tunnel between Google and Microsoft is shielded with unbreakable encryption.",
            walletRisk: "Protects sensitive client contracts, non-disclosure agreements, and wire instructions sent to {{domain}} from intermediate wiretapping.",
            howToFix: "Host an mta-sts.txt policy file over HTTPS at https://mta-sts.{{domain}}/.well-known/mta-sts.txt and add a TXT DNS record for '_mta-sts.{{domain}}'.",
            fixTemplate: "_mta-sts.{{domain}} TXT \"v=STSv1; id=YYYYMMDDT000000Z\"",
            clientPitch: "MTA-STS forces mail servers delivering to {{domain}} to stay inside an encrypted tunnel, stopping network eavesdroppers from downgrading private contracts and invoices to plaintext."
        },
        kev: {
            shortLabel: "CISA KEV",
            icon: "🚨",
            accent: "amber",
            category: "web",
            featured: false,
            keywords: ["most wanted", "known exploited", "ransomware", "zero-day", "cve", "active exploit", "cisa"],
            title: "CISA KEV: The Most-Wanted Exploit List",
            tag: "CONFIRMED ACTIVE ATTACKS",
            acronym: "CISA Known Exploited Vulnerabilities Catalog",
            acronymBreakdown: [
                { term: "CISA", meaning: "The U.S. Cybersecurity and Infrastructure Security Agency tracking real-world attacks." },
                { term: "Known Exploited Vulnerabilities", meaning: "Bugs that criminals are actively using in the wild right now, not theoretical lab scores." }
            ],
            analogy: "Imagine your home inspector hands you a list of 1,000 tiny scratches on the paint, plus ONE note saying: 'Burglars are actively breaking into houses on your street tonight using this exact garage latch.' CISA KEV is that urgent street-level warning. Instead of panicking over thousands of theoretical CVEs, it tells your dev team which flaws attackers are actually weaponizing today.",
            walletRisk: "Patching theoretical low-risk bugs wastes billable sprint hours while a single unpatched KEV flaw on a client portal or CMS can trigger ransomware and emergency downtime.",
            howToFix: "Cross-check your client stack against Orbit Security Labs' offline KEV + EPSS Radar before every sprint and patch any matching KEV entry immediately.",
            fixTemplate: "; Open Orbit Security Labs -> KEV + EPSS Radar and filter by your client stack (WordPress, Shopify, Nginx, etc.)",
            clientPitch: "Instead of burying your team in noisy alerts, we filter threats against the CISA Known Exploited catalog so we prioritize the real vulnerabilities attackers are actively exploiting right now."
        },
        epss: {
            shortLabel: "EPSS",
            icon: "🌦️",
            accent: "cyan",
            category: "web",
            featured: false,
            keywords: ["weather forecast", "probability", "30-day", "first.org", "cvss", "weaponization", "priority"],
            title: "EPSS Score: The 30-Day Weather Forecast",
            tag: "EXPLOIT PROBABILITY MODEL",
            acronym: "Exploit Prediction Scoring System (FIRST.org)",
            acronymBreakdown: [
                { term: "Exploit Prediction", meaning: "Machine-learning odds (0% to 100%) that a vulnerability will be attacked in the next 30 days." },
                { term: "Scoring System", meaning: "A daily data-backed ranking maintained by FIRST.org so teams fix likely attacks before unlikely ones." }
            ],
            analogy: "Traditional severity scores (CVSS) only tell you how heavy a brick is if it falls on your head. EPSS is the 30-day weather forecast telling you the actual chance a storm is headed toward your zip code this month. A 95% EPSS bug gets fixed before lunch; a 0.2% EPSS bug waits for routine maintenance.",
            walletRisk: "Treating every CVE equally burns out engineers and delays launches. Prioritizing by EPSS keeps retainers profitable while blocking the flaws most likely to be hit next.",
            howToFix: "Pair CVSS severity with FIRST 30-day EPSS probability inside Orbit Security Labs to sort remediation queues by real-world exploit likelihood.",
            fixTemplate: "; Prioritize findings with EPSS >= 10% or KEV=TRUE in Orbit Security Labs",
            clientPitch: "We pair severity ratings with 30-day EPSS exploit forecasts so your budget goes straight to fixing high-probability threats instead of chasing theoretical noise."
        },
        sarif: {
            shortLabel: "SARIF",
            icon: "⚙️",
            accent: "cyan",
            category: "agency",
            featured: false,
            keywords: ["github actions", "code scanning", "ci/cd", "bug ticket", "json", "pipeline", "pull request"],
            title: "SARIF 2.1.0: The Universal Bug Ticket",
            tag: "CI/CD SECURITY STANDARD",
            acronym: "Static Analysis Results Interchange Format",
            acronymBreakdown: [
                { term: "Static Analysis Results", meaning: "Structured security findings emitted by scanners during automated checks." },
                { term: "Interchange Format", meaning: "One shared JSON blueprint that GitHub Code Scanning, VS Code, and CI pipelines read natively." }
            ],
            analogy: "Imagine ten different mechanics inspecting your fleet, each writing notes in a different handwriting on random napkins. SARIF is the universal digital inspection form every garage computer reads automatically. When Orbit runs in GitHub Actions, it hands GitHub a standard SARIF ticket so security alerts show up right inside your existing Security tab with zero custom glue code.",
            walletRisk: "Security scans that live only in ad-hoc spreadsheets get ignored before launches. Native SARIF alerts block regressions automatically inside pull requests and CI pipelines.",
            howToFix: "Add CmfH009/Orbit-Security@v1 to your GitHub Actions workflow to upload SARIF 2.1.0 perimeter alerts straight to GitHub Code Scanning on every push or nightly cron.",
            fixTemplate: "- uses: CmfH009/Orbit-Security@v1\n  with:\n    domains: \"{{domain}}\"\n    sarif-output: \"orbit-security.sarif\"",
            clientPitch: "Our automated checks publish in SARIF format directly into GitHub Code Scanning so security regressions get caught in the engineering workflow before they ever reach production."
        },
        audit: {
            shortLabel: "Retainer",
            icon: "⭐",
            accent: "emerald",
            category: "agency",
            featured: true,
            keywords: ["monthly passport", "white-label", "pdf", "care plan", "250", "agency", "executive report", "renewal"],
            title: "Retainer Audit: The Monthly Passport",
            tag: "EXECUTIVE CLIENT PROOF",
            acronym: "White-Label Perimeter Security Stewardship",
            acronymBreakdown: [
                { term: "White-Label", meaning: "Branded with your agency's logo and color palette with zero mention of Orbit Security." },
                { term: "Executive Audit", meaning: "A clean, jargon-free 1-page report translating technical DNS health into business security." },
                { term: "Stewardship", meaning: "Proving your agency actively guards the client's perimeter 24/7 without pulling senior devs off billable sprints." }
            ],
            analogy: "When an architect builds a skyscraper, the building owner can't see the steel rebar deep inside the concrete. If the architect never sends an inspection report, the owner eventually asks: 'Why do we need building maintenance?' A monthly executive audit is like a certified structural safety certificate delivered to your client's desk on the 1st of every month. It proves {{domain}} is locked tight, making your $250/mo retainer the easiest invoice they approve all year.",
            walletRisk: "Without tangible monthly deliverables, non-technical clients forget about invisible backend maintenance. When renewal time comes, they cut maintenance contracts because they don't see what they're paying for.",
            howToFix: "Activate Orbit Security, enter your agency name, and let automated executive PDF audits generate for {{domain}} on the 1st of every month ready to deliver to your clients.",
            fixTemplate: "; Run live DoH audit for {{domain}} -> Click 'Co-Branded PDF' to export client-ready executive proof",
            clientPitch: "Attached is your monthly perimeter security report for {{domain}}. It verifies your email spoofing defenses, subdomain hygiene, and DNS routing are clean so your brand stays protected all month."
        }
    };


    const PAGE_QUIPS = {
        index: [
            "Drop any domain into the DoH terminal—100% client-side, zero server logs! 🛰️",
            "Want the 60-second nickel tour? Hit 🗺️ Tour down on the Space Station dock!"
        ],
        labs: [
            "Welcome to Security Labs! 1,810+ CISA KEVs and 52 takeover signatures loaded locally. 🧪",
            "Click any node in the Subdomain Takeover tree to trace the exact DNS hijack path! 🎯"
        ],
        fleet: [
            "Multi-domain fleet audits export with WebCrypto SHA-256 integrity hashes! 🔐"
        ],
        audit: [
            "Every DNS check here resolves directly via RFC 8484 DoH—no proxy middleman! 🛡️"
        ],
        benchmark: [
            "All latency & coverage numbers here come straight from reproducible local runs! ⚡"
        ],
        portals: [
            "Agency sample portals show how co-branded white-label deliverables look for clients! 💼"
        ],
        about: [
            "Built sovereign and local-first from Missoula, MT—zero cloud bloat! 🚀"
        ],
        features: [
            "Hit Play on the 72-second Studio Walkthrough above, or jump straight to any chapter! 🎬",
            "Check the 4 Autonomous Sentinels and Retainer ROI Studio right below! 🛡️"
        ],
        showcase: [
            "Try the live Simple Cat Jargon Decoder—1-click plain-English client pitches for 21 security topics! 🐱",
            "Inspect co-branded agency partner portals or launch Perimeter Defense Arcade! 🎮"
        ],
        faq: [
            "Clear answers on passive zero-load scanning, $250/mo agency care plans, and CFAA Safe Harbor! ⚖️"
        ]
    };

    const SECTION_QUIPS = {
        "audit-terminal": "Enter any domain above—DoH queries resolve right inside your browser tab! 🛰️",
        "sentinels": "Each sentinel watches a different perimeter layer: DNS, dangling CNAMEs, DMARC, and MX. 🛡️",
        "security-labs": "The Security Labs page packs KEV+EPSS radar, takeover PoCs, and batch fleet scoring! 🧪",
        "open-source-proof": "Plug Orbit-Security@v1 into GitHub Actions to stream SARIF 2.1.0 alerts straight to Code Scanning! ⚙️",
        "simple-cat": "Pick any topic in the live decoder below and copy a plain-English client blurb in one click! 📖",
        "pricing": "Self-serve browser audits stay free—optional fleet tiers scale when agencies want automation. 💎",
        "kev-epss-radar": "CISA KEV + 30-day FIRST EPSS scores pre-joined for sub-5ms client-side search! 📡",
        "takeover-poc-playground": "52 cloud providers across 76 CNAME fingerprints—plus 1-click DNS cleanup commands! 🎯",
        "fleet-sentinel-cockpit": "Audit a whole client roster in one batch and sign the JSON export with WebCrypto SHA-256! 🔐"
    };


    const TOUR_STEPS = [
        {
            targetId: "audit-terminal",
            focusSelector: "#audit-terminal",
            align: "center",
            icon: "🛰️",
            label: "PASSIVE DOH RADAR",
            title: "1/6 🛰️ PASSIVE DOH RADAR",
            text: "RFC 8484 DNS-over-HTTPS audits run 100% inside your browser—zero backend storage, deterministic DMARC/SPF/CNAME grading, and instant co-branded PDFs.",
            btnText: "Next: Platform Hub ➔"
        },
        {
            targetId: "audit-preview",
            focusSelector: "#audit-preview > div",
            align: "top",
            icon: "🎬",
            label: "72s VIDEO & PLATFORM HUB",
            title: "2/6 🎬 72s VIDEO & PLATFORM HUB",
            text: "The 72-second Studio Walkthrough video, 4 Autonomous Sentinels, and Retainer ROI Studio live on our fast Features subpage—jump right to the video below or keep touring!",
            btnText: "Next: Security Labs ➔",
            actionLabel: "Watch 72s Walkthrough Video →",
            actionHref: "features.html?tour=1#product-walkthrough"
        },
        {
            targetId: "security-labs",
            focusSelector: "#security-labs > div",
            align: "top",
            icon: "🧪",
            label: "INTERACTIVE SECURITY LABS",
            title: "3/6 🧪 INTERACTIVE SECURITY LABS",
            text: "Jump into client-side sandboxes for CISA KEV + EPSS prioritization, 52-provider Subdomain Takeover PoCs, and multi-domain Fleet scoring.",
            btnText: "Next: Simple Cat ➔",
            actionLabel: "Open Security Labs Tour →",
            actionHref: "labs.html?tour=1"
        },
        {
            targetId: "simple-cat",
            focusSelector: "#simple-cat",
            align: "center",
            icon: "🐱",
            label: "SIMPLE CAT JARGON DECODER",
            title: "4/6 🐱 SIMPLE CAT JARGON DECODER",
            text: "Translates DMARC, DNSSEC, HSTS, SARIF, KEV, and takeover risks into plain-English analogies with 1-click client copy blurbs on the Showcase page.",
            btnText: "Next: CI/CD Proof ➔",
            actionLabel: "Open Showcase & Decoder →",
            actionHref: "showcase.html?tour=1"
        },
        {
            targetId: "open-source-proof",
            focusSelector: "#open-source-proof > div",
            align: "top",
            icon: "⚙️",
            label: "OPEN-SOURCE & CI/CD PROOF",
            title: "5/6 ⚙️ OPEN-SOURCE & CI/CD PROOF",
            text: "Add CmfH009/Orbit-Security@v1.4.0 to GitHub Actions to emit SARIF 2.1.0 findings straight into GitHub Code Scanning, backed by reproducible benchmarks.",
            btnText: "Next: Pricing ➔"
        },
        {
            targetId: "pricing",
            focusSelector: "#pricing > div",
            align: "top",
            icon: "💎",
            label: "TRANSPARENT AGENCY PRICING",
            title: "6/6 💎 TRANSPARENT AGENCY PRICING",
            text: "Self-serve browser audits stay free forever—with straightforward optional fleet tiers when agencies want automated monitoring and white-label portals.",
            btnText: "🎉 Finish Tour!",
            actionLabel: "Continue Tour: 72s Video & Sentinels →",
            actionHref: "features.html?tour=1"
        }
    ];

    const TOUR_ROUTES = {
        index: TOUR_STEPS,
        features: [
            {
                targetId: "product-walkthrough",
                focusSelector: "#explainer-player-card",
                align: "top",
                icon: "🎬",
                label: "72-SECOND WALKTHROUGH",
                title: "1/3 🎬 72-SECOND WALKTHROUGH",
                text: "Watch the studio briefing with audio or click any chapter pill below—browser DoH audits, co-branded PDFs, KEV + EPSS radar, takeover trees, and GitHub SARIF.",
                btnText: "Next: PDF & ROI Studio ➔"
            },
            {
                targetId: "audit-preview",
                focusSelector: "#audit-preview > div",
                align: "top",
                icon: "📄",
                label: "WHITE-LABEL PDF & ROI STUDIO",
                title: "2/3 📄 WHITE-LABEL PDF & ROI STUDIO",
                text: "Inspect the 3-page co-branded executive PDF flipbook and model how $29–$99/mo Orbit plans back $250/mo agency care plans.",
                btnText: "Next: Sentinels ➔"
            },
            {
                targetId: "sentinels",
                focusSelector: "#sentinels > div",
                align: "top",
                icon: "🛡️",
                label: "AUTONOMOUS SENTINELS",
                title: "3/3 🛡️ AUTONOMOUS SENTINELS",
                text: "Four passive sentinels continuously guard DNS records, dangling CNAMEs, SPF deliverability, DMARC spoofing, and Null-MX routing.",
                btnText: "🎉 Finish Features Tour!",
                actionLabel: "Continue Tour: Showcase & Decoder →",
                actionHref: "showcase.html?tour=1"
            }
        ],
        showcase: [
            {
                targetId: "simple-cat",
                focusSelector: "#simple-cat > div",
                align: "top",
                icon: "🐱",
                label: "SIMPLE CAT JARGON DECODER",
                title: "1/3 🐱 SIMPLE CAT JARGON DECODER",
                text: "Search 21 security concepts and copy plain-English client explanations in one click—zero cybersecurity jargon required.",
                btnText: "Next: Partner Portals ➔"
            },
            {
                targetId: "portals",
                focusSelector: "#portals > div",
                align: "top",
                icon: "🏢",
                label: "CO-BRANDED AGENCY PORTALS",
                title: "2/3 🏢 CO-BRANDED AGENCY PORTALS",
                text: "Preview 9 live white-label partner portals branded with custom agency logos, palettes, and downloadable executive deliverables.",
                btnText: "Next: Founder & Stack ➔"
            },
            {
                targetId: "founder",
                focusSelector: "#founder > div",
                align: "top",
                icon: "🧭",
                label: "BUILT FOR REAL AGENCIES",
                title: "3/3 🧭 BUILT FOR REAL AGENCIES",
                text: "AGPLv3 + Commercial dual-licensed open-core CLI on PyPI paired with optional zero-ops Agency Cloud—built local-first with full empirical verification.",
                btnText: "🎉 Finish Showcase Tour!",
                actionLabel: "Continue Tour: Security Labs →",
                actionHref: "labs.html?tour=1"
            }
        ],
        faq: [
            {
                targetId: "faq",
                focusSelector: "#faq > div",
                align: "top",
                icon: "❓",
                label: "AGENCY OPERATOR FAQ",
                title: "1/2 ❓ AGENCY OPERATOR FAQ",
                text: "Straight answers on passive zero-load DoH auditing, white-label PDF rights, billing, and rolling out $250/mo client care plans.",
                btnText: "Next: Safe Harbor Legal ➔"
            },
            {
                targetId: "legal",
                focusSelector: "#legal > div",
                align: "top",
                icon: "⚖️",
                label: "CFAA SAFE HARBOR & MSA",
                title: "2/2 ⚖️ CFAA SAFE HARBOR & MSA",
                text: "Read our passive-only authorization rules and copy the ready-made client MSA authorization clause.",
                btnText: "🎉 Finish FAQ Tour!",
                actionLabel: "Back to Main Radar Tour →",
                actionHref: "index.html?tour=1"
            }
        ],
        labs: [
            {
                targetId: "kev-epss-radar",
                focusSelector: "#kev-epss-radar > div",
                align: "top",
                icon: "📡",
                label: "CISA KEV + EPSS RADAR",
                title: "1/3 📡 CISA KEV + EPSS RADAR",
                text: "1,810+ Known Exploited Vulnerabilities pre-joined with FIRST 30-day EPSS weaponization scores—searchable in <5ms completely offline in-browser.",
                btnText: "Next: Takeover Lab ➔"
            },
            {
                targetId: "takeover-poc-playground",
                focusSelector: "#takeover-poc-playground",
                align: "top",
                icon: "🎯",
                label: "SUBDOMAIN TAKEOVER LAB",
                title: "2/3 🎯 SUBDOMAIN TAKEOVER LAB",
                text: "Simulate 52 cloud provider signatures across 76 CNAME fingerprints with an animated 5-node attack tree and copy-paste DNS remediation.",
                btnText: "Next: Fleet Portal ➔"
            },
            {
                targetId: "fleet-sentinel-cockpit",
                focusSelector: "#fleet-sentinel-cockpit",
                align: "top",
                icon: "🛰️",
                label: "ZERO-KNOWLEDGE FLEET",
                title: "3/3 🛰️ ZERO-KNOWLEDGE FLEET",
                text: "Audit multiple domains in one batch with WebCrypto SHA-256 signed JSON exports—zero domain lists ever leave your browser.",
                btnText: "🎉 Finish Labs Tour!",
                actionLabel: "Back to Main Radar →",
                actionHref: "index.html"
            }
        ]
    };


    const DEFENSE_THREAT_SPECS = [
        {
            type: 'cname',
            name: 'Dangling CNAME',
            payload: 'orphaned-promo.s3.aws',
            color: '#ef4444',
            symbol: '💀',
            speed: 1.15,
            hp: 1,
            pts: 100,
            radius: 18
        },
        {
            type: 'mx',
            name: 'Spoofed MX',
            payload: 'mail.fake-spoof.io',
            color: '#a855f7',
            symbol: '👾',
            speed: 1.25,
            hp: 1,
            pts: 120,
            radius: 18
        },
        {
            type: 'spf',
            name: 'SPF PermError',
            payload: 'spf.permerror.fail',
            color: '#f59e0b',
            symbol: '⚠️',
            speed: 1.05,
            hp: 1,
            pts: 90,
            radius: 18
        },
        {
            type: 's3',
            name: 'Abandoned S3 Bucket',
            payload: 's3.orphaned-leak.aws',
            color: '#06b6d4',
            symbol: '📡',
            speed: 1.20,
            hp: 1,
            pts: 110,
            radius: 18
        }
    ];


    window.OrbitSimpleCatData = {
        DICTIONARY,
        DICTIONARY_CATEGORIES,
        DICTIONARY_ALIASES,
        PAGE_QUIPS,
        SECTION_QUIPS,
        TOUR_STEPS,
        TOUR_ROUTES,
        DEFENSE_THREAT_SPECS,
    };
})();
