# Research: Security and Containment Safety Hardening

Decisions come from reading the code and from the audit reproductions with fake services. No real router was tested.

## 1. Tracking blocks and retrying removal

**Decision**: Save the block as `applying` before contacting a gateway. Ending a block moves it to `removal_pending`. The existing one-second timer starts due removals, with one removal in flight per block and 30 seconds between attempts. Progress is tracked per gateway. On startup, `applying` becomes `removal_pending`.

**Rationale**: The snapshot already survives restarts and is saved synchronously. A fixed 30-second delay plus the 5-second call timeout fits the 60-second target.

**Alternatives considered**:
- Separate job table or queue: adds a second source of truth for a few blocks.
- Exponential delay: would miss the recovery target after a long outage.
- nftables sets with timeouts: rules would expire on the router by themselves, which is a strong future improvement. It does not cover OPNsense or saved UCI rules, and needs testing on real routers.

## 2. What counts as confirmed removal

**Decision**:
- OpenWrt: a successful listing without the block tag confirms removal. A missing table also counts. Any other non-zero `nft` result, missing credential or timeout is a failure. Saved UCI rules must also be confirmed absent.
- OPNsense: require a successful delete, then confirm that the alias list no longer contains the address.
- Contact only recorded gateways. Never fall back to other gateways in the site.

**Rationale**: Today an empty listing caused by an error looks the same as an absent rule, and one gateway's success hides another's failure.

**Alternatives considered**: Trusting the delete response alone. Rejected because it cannot prove the result after a timeout.

## 2a. Temporary DNS blocks

**Decision**: Use the same block lifecycle as the firewall, with one result per live DNS server. For each server:

1. Read the current rule for the domain. If the read fails, change nothing and report a failure.
2. If the owner already blocks the domain, change nothing and count it as blocking.
3. If the owner explicitly allows it, or a disabled rule exists, change nothing and report that the server is not blocking.
4. Otherwise save that OpenShield is creating the rule, add it, and read it back.

On removal, contact only servers where OpenShield created a rule. Delete that rule and read again to confirm. Check both HTTP status and the reply's own status field, because Technitium can report an error in a successful HTTP reply. Run all rule changes, manual and temporary, through one queue per DNS server.

Blocks from older versions have no per-server record. OpenShield only reads the servers for these, and never deletes the rule.

A DNS service type without rule support is not a live target.

**Rationale**: Today removal deletes the owner's own Pi-hole rules, hides delete errors, and a block is "verified" even when every server fails. AdGuard replaces its whole rule list, so two simultaneous changes can lose one.

**Alternatives considered**:
- Replace an allow rule and restore it later: loses Pi-hole comments and groups, and overrides a person's choice.
- Delete the rule of an older block automatically: could erase the owner's own rule.
- A separate DNS retry mechanism: duplicates the firewall lifecycle.

## 3. Races

**Decision**: After applying, re-read the block. If it is no longer `applying`, keep it in `removal_pending` and schedule another removal. Reconciliation re-checks that a block is still active immediately before and after re-applying it. Refuse a second outstanding block for the same normalised address or domain, and refuse manual list changes for a domain while its block is outstanding.

**Rationale**: The kill switch can run during an apply, and a sync can restore a rule while it is ending. The OPNsense alias holds addresses, not block IDs, so two blocks would cancel each other.

**Alternatives considered**: A global firewall lock. Rejected because an offline gateway would delay the kill switch.

## 4. Preventing lockout

**Decision**: Protect loopback and unspecified addresses, local network interfaces, resolved hosts of all live gateways, and `OPENSHIELD_PROTECTED_IPS`. If a gateway selected for the block cannot be resolved, refuse the live block. An unresolvable gateway that is not selected does not stop it. In a container without the setting, refuse live blocks of private addresses.

**Rationale**: With Docker bridge networking the router sees the host address, which the container cannot discover. Public addresses can still be blocked without configuration.

**Alternatives considered**:
- Local interfaces only: does not protect Docker, the recommended installation.
- Protecting every private address: prevents legitimate device isolation.

## 5. Maintenance with outstanding blocks

**Decision**: One shared store method tries to remove affected blocks, then throws if any remain. Reset, demo load, restore, gateway or DNS server removal, switch to mock, credential clearing and destination change call it before changing anything. An administrator can close an unremovable block after confirming manual cleanup.

**Rationale**: Without the manual close, a permanently lost gateway could never be deleted.

**Alternatives considered**: A force flag on each action. Rejected because it makes it easy to abandon several blocks at once.

## 6. Credential destinations

**Decision**: Compare URL origins: protocol, host and port. SMTP uses host, port and security mode. On change, delete the saved credential unless a new secret comes in the same request. Telegram always uses its fixed service, so a chat change keeps its token. Restore also deletes credentials for missing or changed services. Environment credentials are resolved in one helper and only match their configured URL origin.

**Rationale**: Environment passwords are currently sent to any service of the same kind, so clearing only saved credentials would leave the hole open. OPNsense and CrowdSec have no URL variable, so two are added.

**Alternatives considered**: Host-only comparison. Rejected because a change from HTTPS to HTTP exposes the secret.

## 7. Browser requests and ingestion

**Decision**: Before body parsing, reject `POST`, `PUT`, `PATCH` and `DELETE` under `/api` when `Origin` is present and its host does not match `Host` or the configured `APP_URL` origin. Reject `Origin: null`. Allow a missing `Origin`.

When login is required, ingestion accepts a valid token or a session with the operator or admin role. If a token is configured, it is also required when login is off, except for such a session. Replies omit `state`.

**Rationale**: Browsers send `Origin` on cross-site changes, while router scripts normally do not. `App.tsx` uses ingestion from a signed-in browser and should not hold the token.

**Alternatives considered**: CSRF tokens. Rejected because they need client changes and do not fit the no-login mode. DNS rebinding remains out of scope.

## 8. Companion node

**Decision**: Reuse `OPENSHIELD_INGEST_TOKEN` for every `/api/v1` route. With no token configured, refuse data access. Health stays open. Compose publishes the port on `127.0.0.1` by default. The main server sends the token only when the adapter URL matches the `OPENSHIELD_NODE_URL` origin.

**Rationale**: The default installation still starts with one command, because health checks need no token. `OPENSHIELD_NODE_URL` is documented and set by Compose but not read by the server today.

**Alternatives considered**: Making Compose fail without a token. Rejected because the node is not needed for the basic dashboard.

## 9. Testing HTTP behaviour

**Decision**: Start `node server.ts` as a child process with a temporary database, an unused port and a clean environment.

**Rationale**: `server.ts` listens when imported. A child process tests the real route order without a refactor or new dependency.

**Alternatives considered**: Splitting the app factory from startup. Not needed for this feature.
