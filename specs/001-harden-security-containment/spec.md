# Feature Specification: Security and Containment Safety Hardening

**Feature Branch**: `001-harden-security-containment`

**Created**: 2026-12-03

**Status**: Draft

**Input**: User description: "Fix the must-fix audit findings 1-11: admin setup takeover, ignored deployment settings, loss of DNS filter rules, temporary blocks that are never removed, self-lockout, orphaned blocks, credential disclosure, workspace disclosure through ingestion, cross-site requests, private data in the repository, and the unprotected companion node. Each fix needs a regression test. Audit findings 12-19 are out of scope."

**Scope change (2026-12-03)**: The owner added temporary DNS blocks and audit finding 12, so that the feature follows constitution principles III and V. Audit findings 13-19 remain out of scope.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Only authorised people control OpenShield (Priority: P1)

The owner turns on login and expects nobody else to become an administrator, read the network inventory, or change settings from another website.

**Why this priority**: Whoever controls OpenShield controls the firewall. Every other protection depends on this one.

**Independent Test**: Start a deployment with login settings, then try setup, reading, ingestion and cross-site changes as an anonymous visitor. All must be refused.

**Acceptance Scenarios**:

1. **Given** an administrator defined in the deployment settings, **When** an anonymous visitor submits the initial setup form, **Then** it is refused and no account or session is created.
2. **Given** the documented login settings in the container deployment, **When** it starts, **Then** login is required.
3. **Given** login is required and no ingest token is configured, **When** an anonymous sender submits events, **Then** the request is refused.
4. **Given** a sender with a valid ingest token, **When** it submits events, **Then** it receives only the processing result, never workspace data.
5. **Given** any login configuration, **When** a page from another website sends a state-changing request, **Then** it is refused and nothing changes.
6. **Given** login is required, **When** an anonymous visitor writes a protected path with different letter case, **Then** the request is refused.

---

### User Story 2 - Temporary blocks are always removed (Priority: P1)

An operator blocks an address on gateways, or a domain on DNS servers, for a limited time. The block ends on every one of them, even if one was offline when the time ran out.

**Why this priority**: A forgotten block cuts off a device while the dashboard says it is free.

**Independent Test**: Apply a block to simulated gateways, take one offline, end the block, and bring the gateway back.

**Acceptance Scenarios**:

1. **Given** an active block and an offline gateway, **When** the block expires, is rolled back, or is cancelled by the kill switch, **Then** it is shown as awaiting removal and removal is retried.
2. **Given** a block on two gateways, **When** only one confirms removal, **Then** the block stays awaiting removal for the other.
3. **Given** a block awaiting removal, **When** OpenShield restarts, **Then** retries continue.
4. **Given** a block awaiting removal, **When** every gateway confirms, **Then** it takes the final status matching why it ended.
5. **Given** an active DNS block and an offline DNS server, **When** the block ends, **Then** it stays awaiting removal until that server confirms.
6. **Given** a domain the owner had already blocked on a DNS server, **When** a temporary block of it ends, **Then** the owner's rule is still there, and the dashboard still shows the domain as blocked.
7. **Given** a DNS block created before this upgrade, **When** it ends and OpenShield cannot tell who made the rule, **Then** the rule is not deleted and the block stays visible until the rule is gone or an administrator closes it.

---

### User Story 3 - Blocking cannot lock OpenShield out (Priority: P1)

An operator blocks an address. OpenShield refuses addresses it needs to reach the gateway, and never loses track of a rule it may have applied.

**Why this priority**: A lockout can only be fixed by hand on the router.

**Independent Test**: Try to block protected addresses, then interrupt the connection while a valid block is being applied.

**Acceptance Scenarios**:

1. **Given** an address belonging to OpenShield or a gateway, **When** an operator tries to block it, **Then** it is refused with a reason and no gateway is contacted.
2. **Given** the connection fails after a rule may have been applied, **When** the operation ends, **Then** a record exists and removal is attempted.
3. **Given** OpenShield stops while applying a block, **When** it restarts, **Then** that block is treated as awaiting removal.
4. **Given** live DNS servers that all fail, **When** a domain block is requested, **Then** it is not shown as verified and the incident is not shown as contained.
5. **Given** two DNS servers and one failure, **When** a domain block is requested, **Then** the result names the server that is not blocking.

---

### User Story 4 - Maintenance does not abandon blocks or rules (Priority: P2)

An administrator resets the workspace, loads the demo, restores a backup, or changes a gateway without leaving hidden rules behind. Custom DNS filter rules are never erased by a failed read.

**Why this priority**: The damage is serious but needs a deliberate action or a service fault.

**Independent Test**: Run each maintenance action with an outstanding block, and add a DNS rule while the filter cannot return its current list.

**Acceptance Scenarios**:

1. **Given** outstanding blocks, **When** a reset, demo load or restore is requested, **Then** they are removed first, or the action is refused and nothing is cleared.
2. **Given** a gateway with outstanding blocks, **When** someone removes it, disconnects it, clears its credential or changes its destination, **Then** the same rule applies.
3. **Given** a permanently lost gateway, **When** an administrator confirms manual cleanup of a block, **Then** it is closed and the decision is audited.
4. **Given** the DNS filter cannot return its rules, **When** a rule change is requested, **Then** the change fails and the filter is not modified.

---

### User Story 5 - Secrets and private network data stay private (Priority: P2)

The owner can trust that saved passwords reach only the service they were saved for, that the companion node is not open to the LAN, and that their home network is not published.

**Why this priority**: These are disclosure risks that need access or exposure to be exploited.

**Independent Test**: Change a service destination and observe what it receives; call the node without a token; inspect the published site.

**Acceptance Scenarios**:

1. **Given** a service with a saved credential, **When** its destination changes without a new credential, **Then** the saved credential is deleted and never sent to the new destination.
2. **Given** a credential from the deployment settings, **When** a service points elsewhere than its configured destination, **Then** the credential is not sent.
3. **Given** the companion node, **When** a data request has no valid token, **Then** it is refused.
4. **Given** a default deployment, **When** another LAN device contacts the node, **Then** it cannot connect.
5. **Given** a new published build, **When** its files are inspected, **Then** no uploaded screenshots, notes or databases are present.

### Edge Cases

- The kill switch, a rollback or expiry happens while a block is being applied: the block must still end up removed.
- A gateway resynchronises while a block is ending: it must not re-create the rule.
- A second block is requested for an address or domain that already has an outstanding block: it is refused, so ending one cannot cancel the other.
- A DNS server has an explicit allow rule for the domain: the rule is kept, and that server is reported as not blocking.
- The owner changes a domain's list status by hand during a temporary block: it is refused until the block ends.
- Two domain blocks end at the same time on one DNS server: neither change may overwrite the other. The same applies to a manual change made at the same time as a temporary one.
- A configured gateway's name cannot be resolved: live blocks on that gateway are refused, but blocks on other gateways still work.
- A rule is already absent at removal: this counts as confirmed only if the gateway actually answered.
- OpenShield runs in a container and cannot see the address the router sees.
- A destination changes only in protocol or port: it counts as a new destination.
- Requests without browser origin information, such as router scripts, keep working.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST refuse initial setup when any administrator exists, including one defined in the deployment settings.
- **FR-002**: The container deployment MUST apply every documented login, session, ingest and firewall credential setting.
- **FR-003**: System MUST leave DNS filter rules unchanged when the current rules cannot be read.
- **FR-004**: System MUST keep a block outstanding until every gateway or DNS server that may hold it confirms removal, whatever ended it.
- **FR-005**: System MUST retry outstanding removals automatically, including after a restart and while the kill switch is active.
- **FR-006**: Users MUST be able to see which blocks, gateways and DNS servers await removal, and the last error.
- **FR-007**: System MUST refuse to block its own addresses, gateway addresses and administrator-listed protected addresses. It MUST refuse a live block on a gateway whose own address cannot be determined.
- **FR-008**: When OpenShield cannot determine its LAN address, it MUST refuse live blocks of private addresses until protected addresses are configured.
- **FR-009**: System MUST save a block record before contacting a gateway or DNS server, and treat an uncertain result as needing removal.
- **FR-010**: System MUST refuse a second block for an address or domain with an outstanding block.
- **FR-011**: Reset, demo load, backup restore, and gateway or DNS server removal, disconnection, credential clearing or destination change MUST first remove affected blocks, or fail without clearing anything.
- **FR-012**: Administrators MUST be able to close an unremovable block by confirming manual cleanup; this MUST be audited.
- **FR-013**: System MUST delete a saved credential when its destination changes and no new credential is supplied, for services and alert destinations, including through backup restore.
- **FR-014**: Credentials from deployment settings MUST be sent only to the destination configured for them there.
- **FR-015**: Ingestion replies MUST contain only the processing result.
- **FR-016**: When login is required, ingestion MUST require a valid ingest token or a signed-in user allowed to make changes.
- **FR-017**: System MUST refuse state-changing browser requests from other sites, whether login is on or off.
- **FR-018**: The companion node MUST require the ingest token for all data access and refuse it when no token is configured.
- **FR-019**: The companion node MUST be reachable only from its own host by default.
- **FR-020**: The current repository and published build MUST NOT contain uploaded network screenshots, notes or runtime databases, and new runtime databases MUST be excluded from version control.
- **FR-021**: Every corrected behaviour MUST have an automated check that fails on the old behaviour.
- **FR-022**: System MUST show a live block as verified, and its incident as contained, only when at least one live gateway or DNS server confirms it. A block with no live target MUST be shown as simulated, not verified, in every view. Partial failures MUST be named.
- **FR-023**: Ending a temporary DNS block MUST remove only a rule that OpenShield created for it. Existing allow and block rules, and rules whose creator is unknown, MUST be kept.
- **FR-024**: System MUST refuse manual list changes for a domain with an outstanding block, and new manual DNS blocks while the kill switch is active.
- **FR-025**: Login and ingestion checks MUST apply to every spelling of a path that reaches the same function, including different letter case.

### Key Entities

- **Block**: A temporary restriction on one address or domain, with its end time, status, reason for ending, and removal progress.
- **Target result**: The state of a block on one gateway or DNS server: not confirmed, applied, removed, or failed with an error. For DNS, it also records whether OpenShield created the rule.
- **Service credential**: A secret tied to exactly one destination.
- **Protected address**: An address that must never be blocked.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of anonymous setup, read, ingestion and cross-site attempts in the acceptance scenarios are refused when login is required.
- **SC-002**: After an offline gateway or DNS server returns, outstanding blocks are removed within 60 seconds. Older DNS blocks whose rule creator is unknown are excluded, because they may need an administrator.
- **SC-003**: No tested failure, restart or maintenance action leaves a possible gateway or DNS rule without a visible record.
- **SC-004**: No attempt to block a protected address contacts a gateway.
- **SC-005**: No saved secret reaches a changed destination in any tested path.
- **SC-006**: Existing custom DNS filter rules are unchanged after every simulated read failure and every temporary block.
- **SC-007**: The published build contains zero files from the private upload folder.
- **SC-008**: All 12 audit findings have at least one automated check, and all existing checks still pass.
- **SC-009**: No tested live block is shown as verified without a confirmation from a live gateway or DNS server.

## Assumptions

- A deployment is one OpenShield process serving a home or small office.
- Login stays optional on a trusted LAN. This feature does not turn it on by default.
- Temporary firewall and DNS blocks are covered. Manual DNS list changes are permanent choices by a person and are not retried.
- Removing private files from old repository history and published copies is a manual owner step, because it rewrites shared history.
- Protection against attackers who control name resolution (DNS rebinding) is out of scope; enabling login reduces that risk.
- Audit findings 13-19 are out of scope.
