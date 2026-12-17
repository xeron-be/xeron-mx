<div align="center">

# XeronMX

**Your mail server goes down. You do not lose a single email.**

*A resilient backup MX appliance with real-time visibility, encrypted spool, and full operational control.*

[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)
[![Built with](https://img.shields.io/badge/built%20with-Go-00add8.svg)](https://go.dev)
[![Release](https://img.shields.io/github/v/release/xeron-be/xeron-mx?label=release&color=green)](https://github.com/xeron-be/xeron-mx/releases)

</div>

---

## Overview

When you self-host your email (Mailcow, Mail-in-a-Box, Stalwart, or standalone Postfix), unexpected downtime can happen: power outages, network hiccups, kernel updates, or maintenance windows. While remote mail servers are supposed to retry delivering deferred mail, retry intervals vary widely, and aggressive senders may bounce messages after only an hour.

The proven solution is a **backup MX**: a secondary mail server that queues incoming messages during an outage and delivers them reliably once the primary returns. 

Traditional backup MX setups relying on handwritten Postfix configurations are often black boxes. When an outage occurs, operators have little insight into queue health, spool state, or delivery progress.

**XeronMX solves this problem.** It is a single, self-contained Docker appliance built for transparency and security:
- **Receives** inbound mail for configured domains on port 25 when your primary server is unreachable.
- **Holds** messages in an encrypted streaming spool (AES-256-GCM) on disk.
- **Monitors** your primary server using real SMTP handshakes, not simple ICMP pings.
- **Drains** the queue automatically with exponential backoff and jitter as soon as the primary recovers.
- **Displays** live queue depth, primary health, and audit logs via an embedded web UI and Server-Sent Events (SSE).
- **Protects** against storage saturation (Spool Disk Guard) and enables smooth server maintenance (Graceful Drain Mode).
- **Secures** communications with automatic Let's Encrypt certificates for both SMTP STARTTLS and the web dashboard.
- **Relays** outbound mail over port 587 with DKIM signing (RSA-2048 and ed25519) and destination-based routing.

XeronMX focuses strictly on its core job: it stores no user mailboxes and requires no complex database cluster. It acts as the resilient perimeter safeguard standing in front of your mail infrastructure.

---

## Architectural Principles

1. **Strictly Non-Open Relay**: Mail is accepted exclusively for domains explicitly configured and enabled by the administrator. There are no wildcard routes or open relay mechanisms.
2. **Graceful Deferral (4xx over 5xx)**: If disk space drops below safety thresholds, or if the server enters maintenance mode, XeronMX returns polite temporary SMTP codes (`452` or `421`). Senders back off and retry later without bouncing.
3. **At-Least-Once Delivery**: Messages are deleted from the local spool only after the destination mail server returns an explicit `250 OK`. No email is lost.

---

## How It Works

```
                    ┌──────────────────────────┐
   Internet ───────▶│  MX 10   mail.you.com    │   Primary Server
                    └──────────────────────────┘
                                 ▲
                                 │  Forwards when back online
                    ┌────────────┴─────────────┐
   Internet ───────▶│  MX 20   mx2.you.com     │   XeronMX Backup
                    └──────────────────────────┘
```

DNS configuration requires only two MX records. Sending servers always target priority 10 first and route to priority 20 only when the primary server is unreachable:

```dns
you.com.   IN  MX  10  mail.you.com.
you.com.   IN  MX  20  mx2.you.com.
```

---

## Quick Start

### 1. Run with Docker Compose

Download the official `docker-compose.yml` file and launch the service:

```bash
mkdir xeronmx && cd xeronmx
curl -O https://raw.githubusercontent.com/xeron-be/xeron-mx/main/docker-compose.yml
docker compose up -d
```

Open `http://your-host:8080` in your browser. The setup wizard guides you through:
1. Creating your initial administrator account.
2. Registering your first domain and primary server address.
3. Testing live connectivity to the primary mail server.
4. Viewing the exact DNS records to publish.

Once an administrator account is registered, the setup wizard locks permanently.

**Image tags.** The image is published for `linux/amd64` and `linux/arm64`:

| Tag | What it is |
|-----|------------|
| `latest` | The newest stable release. This is what `docker-compose.yml` pulls. |
| `1.2.1`, `1.2` | A specific release, or the newest patch of a minor version. Pin one of these in production. |
| `edge`, `sha-<commit>` | The current `main` branch, rebuilt on every push. For testing only. |

### 2. Scripting with the REST API

All web dashboard capabilities are accessible through the REST API. You can use a session cookie jar or an API token:

```bash
API=localhost:8080/api/v1
JSON="Content-Type: application/json"

# First-time initialization only:
curl -X POST $API/setup -H "$JSON" -c jar -d '{"email":"admin@you.com","password":"a long secure passphrase"}'

# Add a domain:
curl -X POST $API/domains -b jar -H "$JSON" -d '{"name":"you.com","primary_host":"mail.you.com"}'

# Test connectivity to primary:
curl -X POST $API/domains/1/test -b jar

# Inspect queue and primary state:
curl $API/status -b jar
```

---

## Key Capabilities

### Encrypted Spool at Rest
Every spooled message body is encrypted with AES-256-GCM before writing to disk, using the streaming construction popularized by `age`. Attachments of any size are processed in constant memory. Tampered or truncated spool files fail authentication upon decryption. The encryption key is generated at first boot with restrictive permissions (`0600`) at `<data_dir>/master.key`.

### Spool Disk Guard (Storage Quota Protection)
To prevent disk exhaustion and protect SQLite database integrity, XeronMX actively monitors available storage on the spool volume. If available space drops below `queue.min_free_disk_bytes` (default: 1 GiB), incoming SMTP transactions on ports 25 and 587 are refused at `MAIL FROM` with:
```text
452 4.3.1 Insufficient system storage
```
Sending servers temporarily defer delivery, allowing time to clear disk space or drain the queue.

### Graceful Maintenance Drain Mode
Before restarting the host for OS updates or maintenance, administrators can place the node into drain mode via the CLI or web dashboard:
```bash
xeronmxctl drain --wait
```
In drain mode, inbound intake rejects new connections with:
```text
421 4.3.2 Service temporarily unavailable, server is draining for maintenance
```
Upstream servers immediately fail over to alternate secondary MX nodes or defer. Meanwhile, background delivery workers continue flushing queued messages to the primary until the spool reaches zero.

Drain mode set from the panel, the API or the CLI lasts until the process restarts, deliberately: the usual sequence is drain, stop, update, start, and a backup MX that silently kept refusing mail after that would be worse than one that resumes. To keep a node drained across restarts, set `maintenance.drain: true` (or `XERONMX_MAINTENANCE_DRAIN=true`).

### Inbound Perimeter Protection (DNSBL & ClamAV)
- **DNSBL IP Reputation**: Real-time concurrent checks against configurable blocklists (such as `zen.spamhaus.org` and `bl.spamcop.net`). Listed IPs are rejected at connection with `554 5.7.1` before accepting message data. Private RFC 1918 and loopback addresses are automatically bypassed.
- **ClamAV Streaming Antivirus**: Scans incoming message bodies via `zINSTREAM` over TCP or UNIX sockets. Detected threats can be quarantined or rejected. The scanner fails open if ClamAV is temporarily offline, and messages larger than `clamav.max_size_bytes` (25 MiB by default, clamd's own `StreamMaxLength`) are not sent to it. Every message records the outcome (`clean`, `infected: <name>`, `skipped: larger than ...`, `failed: ...`), shown in the message detail in the panel and on the timeline, so an unscanned message is never mistaken for a clean one. Raise both limits together to scan everything.

### Authenticated Outbound Submission (Port 587)
For environments where the primary server can receive but cannot send directly (for example, residential IP blocks or untrusted subnets), XeronMX accepts authenticated SMTP submissions:
- Dedicated submission accounts with Argon2id password hashing.
- Mandatory TLS before credentials can be transmitted.
- Restrictable to authorized sender domains.
- Direct delivery via recipient MX lookup or forwarding through an upstream smarthost.

### Amazon SES Sending Identities
When outbound mail is relayed through Amazon SES (`outbound.relay_host: email-smtp.<region>.amazonaws.com`), SES only sends for domains it has verified. Set `outbound.ses.region` and XeronMX manages those identities itself:
- **On adding a domain**: if the domain, or a parent domain, already has an identity in SES that has not failed, it is used as is (a verified `example.com` covers `client.example.com`, so nothing is created and nothing more needs publishing). Otherwise XeronMX creates the identity with Easy DKIM (RSA 2048). An identity found already in SES, created by hand, is used but never deleted.
- **Records and status in the panel**: the domain's *Amazon SES* section lists the three CNAME records to publish (DNS only, unproxied at Cloudflare) and the verification status, checked every `outbound.ses.check_interval` (15 minutes by default) or on demand. A change is recorded on the timeline (`ses_identity_verified`, `ses_identity_failed`), and a failure raises an alert.
- **Submission follows SES**: a sender domain whose identity is still being verified is answered `451 4.7.1`, so the sending server keeps the message and retries; one SES has given up on gets `550 5.7.1`. An outage of the SES API keeps the last known status rather than stopping mail. Bounces are written by XeronMX and handed to the relay directly, so they are never gated; the *Sending* page says whether `MAILER-DAEMON@<smtp.hostname>` is covered by a verified identity, which SES requires.
- **On deleting a domain**: the panel offers to delete its SES identity too, as a separate confirmation (`?ses_identity=delete` in the API). It is refused for an identity XeronMX did not create, one inherited from a parent, and one that other configured domains still send under.

The IAM keys come from the environment only (`XERONMX_SES_ACCESS_KEY_ID`, `XERONMX_SES_SECRET_ACCESS_KEY`), never from the YAML file, and need only `ses:CreateEmailIdentity`, `ses:GetEmailIdentity` and `ses:DeleteEmailIdentity`:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["ses:CreateEmailIdentity", "ses:GetEmailIdentity", "ses:DeleteEmailIdentity"],
    "Resource": "arn:aws:ses:eu-west-3:<account-id>:identity/*"
  }]
}
```

They are not the SMTP credentials of the relay, which SES issues separately for `ses:SendRawEmail`. XeronMX calls the SESv2 API directly, signing with its own Signature Version 4 code (checked against AWS's published test vectors) rather than through the AWS SDK. Without `outbound.ses`, nothing about submission changes.

### Sending Protection (Amazon SES)
Amazon SES judges an account, not a sender: past about 5 % hard bounces or 0.1 % complaints it puts the whole account under review, and it can then pause it, every domain included. One customer writing to an old list could stop everybody's mail. XeronMX watches each domain and stops the one at fault first:
- **What it reads**: with `outbound.ses.configuration_set` set, every message relayed through SES carries the `X-SES-CONFIGURATION-SET` header (SES removes it before delivery, and it is outside the DKIM signature). That configuration set publishes bounces and complaints to SNS, then to an SQS queue (`outbound.ses.events_queue_url`) that XeronMX long-polls with the same IAM user. Nothing on the node has to be reachable from the internet, and events wait in the queue while XeronMX is down.
- **What it counts**, per sender domain over `outbound.ses.protection.window` (7 days): the recipients it sent through SES, the hard bounces and the complaints. Soft bounces, addresses already on a suppression list (SES never sent to them) and bounces of XeronMX's own bounces do not count, as with AWS. A duplicated SQS message counts once.
- **What it does**: from 3 % hard bounces (at least 3) or 1 complaint, a warning on the timeline and an alert. From 5 % (at least 5) or 2 complaints, the domain's sending is suspended: submission answers `550 5.7.1` for that domain only, until an admin lifts the suspension from the panel, which restarts its count. Receiving is never affected. The minimums matter at low volume, where a single mistyped address would otherwise be 10 %; complaints are counted rather than rated, since one complaint already exceeds 0.1 % below a thousand mails.
- **In the panel**: each domain's *Sending reputation* section shows its counts, the addresses that bounced or complained, and the suspend or lift button. Sending can also be suspended by hand, with or without SES.

Setting it up in AWS (region `eu-west-3` here):

```bash
aws sesv2 create-configuration-set --configuration-set-name xeronmx
aws sns create-topic --name xeronmx-ses-events
aws sqs create-queue --queue-name xeronmx-ses-events   # then allow the topic to send to it
aws sns subscribe --topic-arn <topic> --protocol sqs --notification-endpoint <queue-arn> \
  --attributes RawMessageDelivery=true
aws sesv2 create-configuration-set-event-destination --configuration-set-name xeronmx \
  --event-destination-name to-sqs --event-destination \
  'Enabled=true,MatchingEventTypes=BOUNCE,COMPLAINT,SnsDestination={TopicArn=<topic>}'
```

and add `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the queue to the IAM user's policy.

### Cryptographic Signatures: DKIM & ARC
- **DKIM Signing**: Generates and manages RSA-2048 and ed25519 signing keys per domain. Mail relayed through Amazon SES is left unsigned for SES to sign with Easy DKIM, since SES refuses a message that already carries two `DKIM-Signature` headers. Private keys are sealed with the master key. Signatures cover From, Reply-To, Subject, Date, To, Cc, Message-ID, In-Reply-To, References, MIME-Version, Content-Type and Content-Transfer-Encoding with relaxed canonicalization, and were verified end to end with dkimpy through a Postfix relay.
- **ARC (Authenticated Received Chain, RFC 8617)**: Attaches `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` when forwarding mail to your primary server, carrying the SPF and DKIM results XeronMX checked when it received the message. Nothing is claimed that was not checked: with `smtp.sender_auth` off the seal records `none`. A message that already carries an ARC chain (Gmail and Microsoft 365 add one to everything they send) has that chain validated when it arrives, and the new set states the result (`cv=pass` or `cv=fail`); a chain that was already marked failed is not extended. Every accepted message also gets a `Received:` header naming the host that sent it, so the primary's own filters see the original hop.
- **DMARC Compliance Helper**: Queries live DNS records over HTTPS (Google and Cloudflare DoH) to evaluate alignment and recommend publication tags (`p=quarantine` or `p=reject`).

### Sender Authentication, Bounces & Known Recipients
- **SPF and DKIM at intake**: every accepted message is checked (`smtp.sender_auth`, on by default). The check never refuses mail, it records who the sender really is.
- **Bounces only to real senders**: when a recipient or a message is refused by the primary, or a message outlives its retention, XeronMX sends a standard delivery status notification (RFC 3464), but only when the sender was authenticated (SPF pass, or a DKIM signature aligned with the sender's domain). Forged senders of spam get nothing, so the backup MX never becomes a source of backscatter. Set `queue.bounces: off` to disable.
- **How bounces leave**: straight to the sender's MX when the outbound module is off (port 25 must be open outbound, with a PTR and an SPF record for `smtp.hostname`), through the configured relay otherwise. Bounces use the null sender `<>`; a relay that refuses it (Amazon SES does) gets the bounce from `MAILER-DAEMON@<smtp.hostname>` instead, so verify that domain with the relay. Tested end to end through SES: the bounce reached the inbox at Gmail and at Outlook.com with SPF, DKIM and DMARC passing (Microsoft's spam score 1), and Outlook displayed it as a native non-delivery report, reading the reporting host, the recipient and the `5.1.1` status from the machine-readable part. SES also replaces the `Message-ID` header, which breaks XeronMX's own DKIM signature on everything sent through it; with SES, publish SES's Easy DKIM records for your domain so its signature carries DMARC.
- **Known recipients (optional, per domain)**: give a domain its list of valid addresses and any other address is refused at `RCPT TO` with `550 5.1.1`, so the sender is told at once instead of by a bounce. An empty list accepts every address. Managed from the panel, the API, `xeronmxctl domains recipients` or the YAML configuration.

### Health Probes That Do Not Look Like a Scanner
The primary is probed with a real SMTP handshake. While something is at stake (the primary is down, a probe just failed, or mail is waiting for it) probes run every `health.interval` (30s). While it is up with nothing waiting, they slow down to `health.idle_interval` (2m), or to the domain's own interval if it asks for a longer one. A delivery or a recipient check that reaches the primary counts as a probe, so a busy domain is barely probed at all. And since senders only come to the backup MX when the primary does not answer them, mail arriving here while the primary is thought up triggers a probe at once (at most one per `health.interval`).

### Outage History and Reports
Every outage is recorded with its start, end and cause. Each domain shows its availability over 30 days (`GET /api/v1/domains/:id/outages`, `xeronmxctl domains outages <id>`) and the list of outages with how many messages were held during each, how many were delivered and how many are still waiting. Once the primary is back and the mail it held has been delivered (or after `alerts.report_max_wait`), a short report goes out: *"The primary mail server for example.com was unreachable for 42m0s. XeronMX held 17 messages meanwhile, and all of them have been delivered."* It reaches the alert channels, event webhooks (`outage_report`), and, through `alerts.email`, the addresses the domain lists in its report settings, which is how a hosted customer hears about it.

### Several Primaries per Domain
A domain can list up to five other primaries (`host` or `host:port`, same TLS mode), tried in order when the first does not answer, for delivery, probes and recipient checks alike.

### Spam Aimed at the Backup MX
Spammers like to skip the primary and go straight to the backup MX, whose filtering is usually weaker. Two per-domain settings take that away:
- **Accept only during an outage** (`accept_mode: outage`): while the primary answers, recipients get `451 4.4.5` and legitimate senders retry on the primary; spam sent here gets nothing. The state is checked again on the spot before answering, so a primary that has just gone down is seen at once. The one case this costs anything is a sender that cannot reach a primary XeronMX can reach: it waits for its next retry.
- **Verify recipients with the primary** (`verify_recipients`): for a domain without a list of known recipients, each `RCPT TO` is checked with the primary (`MAIL FROM:<>`, `RCPT TO`, never `DATA`), and an address it refuses gets `550 5.1.1` here too. Answers are cached (`smtp.recipient_verification`): a refusal holds for an hour even during an outage, a known address stays known, and an address never checked is accepted while the primary is down. Callouts are capped per domain and minute, so a dictionary attack cannot be relayed onto the primary.

### Known Recipients Synced from the Mail Server
Instead of keeping the list by hand, point a domain at its mail server and XeronMX reads its mailboxes and aliases every `smtp.recipient_sync_interval` (1h): **Mailcow** (read-only API key; a catch-all alias keeps the list empty), **Poste.io** (an administrator's credentials), **Stalwart** (1.x over its JMAP management API, 0.x over `/api/principal`; an API key, or an account allowed to read domains, accounts and mailing lists) or **any URL** that answers one address per line or a JSON list. The secret is sealed with the master key. A failed or empty read leaves the list as it was and records the error once. Panel: *Recipients*; CLI: `xeronmxctl domains source <id> --provider mailcow --url https://mail.example.com --secret-env MAILCOW_KEY`.

### Searching and Acting on the Queue
`GET /api/v1/queue?q=` finds messages by sender, recipient, subject, id or client address, and returns the total count. `POST /api/v1/queue/bulk` retries, releases or deletes a list of messages or everything matching a filter (5000 at most, with a dry run), within the caller's domains, as one audited action. Panel: search box and checkboxes; CLI: `xeronmxctl queue list --search spam.example` and `xeronmxctl queue bulk rm --search spam.example --dry-run`.

### MTA-STS, TLS-RPT and DANE
- **Checking a domain**: *MTA-STS* on a domain (`GET /api/v1/domains/:id/mta-sts`) reads its `_mta-sts` record, fetches its policy, and says whether the backup MX is listed (if it is not, senders that enforce the policy never fall back to it), whether this node can do STARTTLS, and whether TLS-RPT is set; it proposes a policy listing the primaries and this MX.
- **Sending**: direct delivery (and bounces sent straight to the sender's MX) honours the destination's MTA-STS policy (`outbound.mta_sts`, on): under `enforce`, only the MX hosts it lists are used, over verified TLS, and anything else is deferred instead of sent in the clear. With `outbound.dane` and a DNSSEC-validating resolver, an MX whose MX and TLSA records are both validated must present a certificate matching a TLSA record (DANE-EE or DANE-TA), and DANE takes precedence over MTA-STS.

### One ARC Key for the Whole Node
ARC seals are made with the domain's own DKIM key, so a domain without one was forwarded unsealed. Set `arc.domain` (for example your own domain), generate the node key in *Settings* or with `xeronmxctl arc create`, publish its record once, and every domain without a key of its own is sealed with `d=<arc.domain>`. Tell the primaries to trust that domain as an ARC sealer. The key is sealed with the master key, and only seals once its record has been checked.

### White-Label MX Names
A domain can publish its own name for the backup MX (`mx_hostname`, for example `backup.reseller.example` as a CNAME to this node). The DNS guide shows that name, and with ACME on, a certificate is obtained for it once it points here and served to senders that ask for it during STARTTLS. This is what reselling the service without the node's name needs.

### Behind a Load Balancer (PROXY Protocol)
A load balancer that proxies connections (AWS Classic ELB, an NLB with proxy protocol, HAProxy, Envoy, Kubernetes ingress controllers for TCP) hides every sender behind its own address, and SPF, blocklists, per-source limits and the `Received:` header then all see the balancer. List the balancer's addresses in `smtp.proxy_protocol_trusted` and turn on the PROXY protocol (v1 or v2) on its side: XeronMX then reads each sender's real address from the header, on ports 25 and 587. Only the listed ranges may send the header, and they must; anyone else is served normally and cannot use one to claim another address. Tested behind HAProxy with both versions.

### Setting Up the Primary to Receive from XeronMX
Mail held by XeronMX reaches your primary from XeronMX's address, not the original sender's, so the sender's SPF fails there unless the primary knows XeronMX is a relay it trusts. XeronMX gives it what it needs: a `Received:` header naming the original sending host and address, and an ARC seal carrying the SPF, DKIM and ARC results checked when the message arrived. Some ways to use them:
- **Never** add XeronMX's address to the primary's list of networks allowed to relay (`mynetworks` in Postfix): that lets it send anywhere through your primary. Trust it for filtering only.
- **SpamAssassin** (and filters built on it): list XeronMX in `trusted_networks` and `internal_networks`, so SPF and DNS blocklists are evaluated against the host before it, read from the `Received:` header.
- **Microsoft 365 / Exchange Online**: add XeronMX's host name as a trusted ARC sealer, or turn on Enhanced Filtering for the inbound connector and skip XeronMX's address.
- **rspamd** (Mailcow and similar): treat XeronMX as a trusted relay or trust its ARC seal; check your version's documentation for the exact setting.
- DKIM signatures survive the extra hop unchanged, so DMARC passes on DKIM alone for senders that sign, which is most of them.
- Health probes connect, greet and leave without sending mail. Some primaries read frequent probes as a scanner and block the address after a while: Poste.io answers `554 Blacklisted`, and the domain then shows as down while delivery is refused. Probes therefore slow down to `health.idle_interval` (2 minutes) while the primary is up with nothing waiting, and a domain can ask for longer still. If your primary is stricter, exempt XeronMX's addresses from its anti-abuse blocking.

### Verifying Webhooks and Alerts
Event webhooks and the alert webhook are signed the same way when a secret is set. Each request carries `X-XeronMX-Timestamp` (Unix seconds) and `X-XeronMX-Signature: sha256=<hex>`, the HMAC-SHA256 of the timestamp, a dot, and the raw body. Check both, and reject anything more than five minutes old, so a captured request cannot be replayed later. Event webhooks also carry `X-XeronMX-Delivery`, to drop the duplicates that retries can produce.

```python
import hashlib, hmac, time

def verify(secret: bytes, headers, body: bytes) -> bool:
    ts = headers["X-XeronMX-Timestamp"]
    if abs(time.time() - int(ts)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-XeronMX-Signature"])
```

### Multi-Tenancy & Domain-Scoped RBAC
- Roles: `admin` (full system control), `operator` (queue inspection, retries, quarantine release, domain connectivity tests), and `viewer` (read-only telemetry).
- Domain Scoping: Operators and viewers can be restricted to designated domains (`allowed_domains`), isolating queue entries, metrics, timeline and live events. Such an account cannot read node-wide settings (submission accounts, routes, filters, webhooks, cluster), and only an admin can drain the node.
- Private destinations refused: whoever creates a domain chooses its primary, so delivery, health probes and direct sending refuse loopback, private, link-local (cloud metadata) and other non-public addresses, checked on the address actually dialled after DNS resolution. A self-hosted node whose primary sits on a LAN or behind a VPN sets `queue.allow_private_destinations: true`.
- Account security: every password account can change its password from Settings, and turn on two-step verification with any authenticator app (TOTP, RFC 6238), with ten single-use recovery codes, and/or with security keys and passkeys (WebAuthn: ES256, Ed25519, RS256). `http.require_admin_2fa` makes a second factor mandatory for administrators: one without is only let into Settings to set one up. Admins can reset another account's second factor (`xeronmxctl users reset-totp <email>`), which also removes its security keys. API tokens are unaffected, and cannot change their owner's credentials.
- Dynamic OIDC Mapping: Maps external SSO group and role claims from identity providers (Google Workspace, Microsoft Entra ID, Keycloak, Okta) directly to local roles.

### High Availability & Clustering
Multiple XeronMX nodes operate in a shared-nothing model behind equal-priority MX records. Nodes gossip operational telemetry (queue depth, primary state, config fingerprints) over peer-to-peer HTTPS. With `sync_config: true`, followers synchronize domain configurations from the primary node to prevent configuration drift.

### Replicating Held Mail to a Second Node
With `cluster.replication.enabled`, a node streams every message it accepts to the healthiest other node before answering `250`, signed with the cluster secret and checked against its SHA-256. The copy waits there without being delivered, and goes as soon as the original is delivered, failed or expired. If a node stays silent for `cluster.replication.takeover_after` (30 minutes), the node holding its copies delivers them itself and raises a critical alert; when the silent node comes back, it fails what was taken over instead of sending it again. A disk lost with mail on it therefore no longer loses that mail. The trade is a possible duplicate: a message delivered in the last seconds before a node went silent can arrive twice. With `required: true` (three nodes or more), mail no other node took is refused with `451` so the sender keeps it. Mail accepted while no peer was reachable is copied later. Panel: *Cluster*; API: `GET /api/v1/cluster/replication`.

### Delivering Held Mail Now (in Place of ETRN)
When the primary comes back, held mail normally goes at its next retry. *Deliver now* on a domain (`POST /api/v1/domains/:id/flush`, `xeronmxctl domains flush <id>`) probes the primary at once and, if it answers, sends everything held for it immediately. For the primary itself there is a secret flush URL (`xeronmxctl domains flush-url <id> --new`): calling `curl -fsS -X POST https://mx2.you.com/flush/xfl_...` from its boot script or monitoring pulls its mail the moment it is back, without an account. The URL is shown once, can be replaced or removed, and wrong tokens are rate limited. SMTP `ETRN` itself is not offered: the SMTP library XeronMX uses has no hook for extra commands.

### Public Status Page per Domain
Publish a page per domain (`PUT /api/v1/domains/:id/status-page`) at an unguessable address under your node's own name, for the domain's users or your customer's helpdesk: whether the mail server answers, since when it is down, that incoming mail is being kept safe meanwhile, optionally how many messages are waiting (quarantined mail left out), 90 daily bars of availability whose downtime shows on hover or keyboard focus, and the past incidents. It loads nothing from elsewhere and runs no script. It never shows addresses, subjects or the primary's error. It follows the visitor's language (English, French, German, Spanish, Dutch), refreshes itself every minute, and also answers JSON (`?format=json`, with the downtime of each day) for a monitoring tool. Its footer reads "Powered by XeronMX · made by Xeron", with links to the project and to xeron.be. A new link can be generated at any time.

### Usage per Domain
Every domain's activity is counted per day: messages and bytes received, delivered, failed, expired, sent out through submission, the peak of mail held at once, and the time its primary was down (`GET /api/v1/usage`, `GET /api/v1/domains/:id/usage`, `?days=` or `?month=YYYY-MM`, JSON or `?format=csv`). Panel: *Usage*, with a CSV export; CLI: `xeronmxctl usage --month 2026-12 --csv`. Accounts limited to some domains only see theirs. Figures are kept for 400 days.

### Emergency Read Access to Held Mail
During a long outage, someone may need a message that is waiting here. An administrator can allow emergency access for a domain (off by default, ideally with its owner's agreement) and create a link for one recipient, valid 72 hours at most. The link shows only the mail currently held for that address, never quarantined mail, as plain text (HTML is reduced to text, nothing remote is loaded) with its attachments as downloads. Every list, read and download is recorded in the timeline with the visitor's address, links can be revoked one by one, and turning the access off revokes them all. Once the primary is back and the mail delivered, the link has nothing left to show.

---

## Command Line Client (`xeronmxctl`)

The companion binary `xeronmxctl` ships alongside the daemon and is embedded in the Docker container image. Standalone builds for Linux, macOS and Windows (amd64 and arm64) are attached to every [release](https://github.com/xeron-be/xeron-mx/releases):

```bash
# Authenticate:
xeronmxctl login --url https://mx2.you.com --token xmx_...

# Check status:
xeronmxctl status

# Inspect and manage queue:
xeronmxctl queue list --status queued --limit 20
xeronmxctl queue retry 01J8Z...

# Replace a domain's known recipients (one address per line):
xeronmxctl domains recipients 1 --file recipients.txt

# Deliver held mail now, or create a flush URL for the primary to call:
xeronmxctl domains flush 1
xeronmxctl domains flush-url 1 --new

# Usage per domain for a month, as CSV:
xeronmxctl usage --month 2026-12 --csv > usage.csv

# Change a domain's settings, see its outages:
xeronmxctl domains set 1 --fallback mail2.you.com --accept-mode outage --verify-recipients
xeronmxctl domains outages 1 --days 90

# Find and clear spam that reached the backup MX:
xeronmxctl queue list --search casino
xeronmxctl queue bulk rm --search casino --dry-run

# Unlock an administrator who lost their second factor:
xeronmxctl users reset-totp ops@you.com

# Trigger graceful maintenance drain:
xeronmxctl drain --wait

# Cancel drain mode:
xeronmxctl drain --cancel

# Configuration export / import:
xeronmxctl config export > backup.yaml
xeronmxctl config import backup.yaml --dry-run
```

Append `--json` to any command for clean machine-readable output in scripts and automated pipelines.

---

## Configuration Reference

Settings can be specified via YAML (`xeronmx.yaml`) or mapped directly through environment variables (`XERONMX_SMTP_HOSTNAME`, `XERONMX_QUEUE_RETENTION`, etc.):

```yaml
data_dir: /var/lib/xeronmx

smtp:
  addr: ":25"
  hostname: mx2.you.com
  max_message_bytes: 52428800    # 50 MiB

queue:
  max_messages: 100000
  max_bytes: 21474836480        # 20 GiB
  min_free_disk_bytes: 1073741824 # 1 GiB disk guard threshold
  retention: 168h               # 7 days
  workers: 4
  retry_base: 1m
  retry_max: 2h
  allow_private_destinations: false # true if a primary is on a private network

health:
  interval: 30s                 # while down, after a failure, or with mail waiting
  idle_interval: 2m             # while the primary is up with nothing waiting
  failure_threshold: 3
  success_threshold: 2

maintenance:
  drain: false                  # Start in drain mode if needed

http:
  addr: ":8080"
  acme:
    enabled: false
    domains: ["mx2.you.com"]
    email: admin@you.com
    terms_agreed: true
    challenge_addr: ":80"

clamav:
  enabled: false
  addr: "tcp://clamav:3310"
  action: quarantine

outbound:
  enabled: true
  mode: relay
  relay_host: email-smtp.eu-west-3.amazonaws.com
  relay_port: 587
  ses:
    region: eu-west-3           # keys: XERONMX_SES_ACCESS_KEY_ID / XERONMX_SES_SECRET_ACCESS_KEY
    check_interval: 15m
    configuration_set: xeronmx
    events_queue_url: https://sqs.eu-west-3.amazonaws.com/<account-id>/xeronmx-ses-events

dnsbl:
  enabled: false
  zones:
    - zen.spamhaus.org
    - bl.spamcop.net

metrics:
  enabled: true

log:
  level: info
  format: json
```

---

## Kubernetes Helm Chart

A Helm chart is available in `deploy/helm/xeronmx`. It is **beta**: rendered and checked in CI, not yet run behind a real cloud `LoadBalancer` (see the chart's README).

```bash
helm install xeronmx ./deploy/helm/xeronmx \
  --set hostname=mx2.you.com \
  --set ui.ingress.enabled=true \
  --set ui.ingress.host=mx2.you.com
```

The chart deploys a `StatefulSet` ensuring dedicated persistent volumes per replica, integrates with `cert-manager` for automated TLS secrets, and sets `externalTrafficPolicy: Local` on the SMTP Service to preserve client IP addresses.

---

## Building from Source

Requirements: Go 1.26 or newer, Node.js 22 (for UI assets). No CGO is required.

```bash
git clone https://github.com/xeron-be/xeron-mx.git
cd xeron-mx

# Build admin UI:
cd web && npm ci && npm run build && cd ..

# Build static Go binaries:
make build      # Outputs bin/xeronmx and bin/xeronmxctl

# Run test suite with race detector:
make check
```

---

## Licence

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). The source is public, but XeronMX is not open source in the OSI sense: it may be run, studied, modified and shared for noncommercial purposes only. That covers personal use, hobby projects and testing, and use by charities, schools, public research, public safety or health organisations and government institutions.

Any commercial use needs a separate licence from the author, whether that is selling XeronMX, offering it as a paid or hosted service, or running it for a business. Ask through [xeron.be](https://xeron.be).

Releases up to and including 1.0.0 were published under the GNU Affero General Public License v3.0, and those releases remain available under its terms.
