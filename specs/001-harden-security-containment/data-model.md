# Data Model: Security and Containment Safety Hardening

Types live in `src/types/openshield.ts` and are stored in the JSON workspace snapshot. There are no SQL table changes.

## ActionExecution (Block)

Existing fields remain. Changes:

| Field | Type | Rule |
|---|---|---|
| `status` | adds `applying`, `removal_pending` | See transitions |
| `removalReason` | optional `expired`, `rolled_back`, `aborted_kill_switch`, `apply_failed` | Required in `removal_pending` |
| `removalAttempts` | optional integer, 0 or more | Increases when an attempt starts |
| `nextRemovalAt` | optional ISO date | Due immediately on entry, then 30 seconds after each failed attempt |
| `manuallyClosedBy` | optional text | Set only by administrator confirmation |
| `rollbackAvailable` | existing boolean | For live blocks: in `applying`, `active` and `verified`, `true` if the policy supports rollback. Always `true` in `removal_pending`, so a retry can be requested. `false` at the final status |

An **outstanding block** is a live firewall or DNS block in `applying`, `active`, `verified` or `removal_pending`. Simulated blocks never enter `removal_pending`.

Only one outstanding block may exist for a normalised `targetIp` or lower-case `targetDomain`.

### Transitions

```text
request ──> applying ──all or some targets applied───> verified
               │                                          │
               │ no confirmed target,                     │ expiry, rollback,
               │ restart, expiry, rollback, kill switch   │ kill switch
               └──────────────> removal_pending <─────────┘
                                   │       │
                all targets confirm│       │admin confirms manual cleanup
                                   v       v
                                final status
```

Blocks converted from older versions start in `active`. They move to `removal_pending` on expiry, rollback or kill switch, and never become `verified`.

| `removalReason` | Final status |
|---|---|
| `expired` | `expired` |
| `rolled_back` | `rolled_back` |
| `aborted_kill_switch` | `aborted_kill_switch` |
| `apply_failed` | `rolled_back` |

Rules:

- The snapshot is saved in `applying` before the first request that can change a gateway or DNS rule.
- If some targets apply and others fail, the block is `verified` and names the failures. Every recorded target that may hold a rule must confirm removal when it ends.
- `verified` with live enforcement requires at least one `applied` result. With no live target, the stored status stays `verified` with `enforcementMode` set to `simulated`, as today, but the interface shows "simulated" instead of "verified". New simulated blocks save an empty `gatewayResults` list, so they are never mistaken for older blocks.
- If no DNS server may hold a rule created by OpenShield, a failed DNS block goes straight to its final status.
- The related device, incident and router attempt change to their released state only at the final status. The displayed DNS list status then becomes `monitored`, or stays `blocked` if a server has an `applied` result with `ruleCreated` set to `false`, because the owner's own rule remains.
- Entering `removal_pending` keeps the first `removalReason`.
- Expiry, rollback and the kill switch move `applying` to `removal_pending` with the matching reason. The block cannot reach a final status while its apply call is still running; another removal follows that call.
- On startup, `applying` becomes `removal_pending` with `apply_failed`.
- Blocks already marked finished before the upgrade cannot be recovered automatically.

### Blocks from older versions

On startup, convert each `active` or `verified` block where the `gatewayResults` field is missing. An empty list does not count as missing.

| Block | Conversion |
|---|---|
| DNS, with live DNS servers configured | Add a `pending` result without `ruleCreated` for every live DNS server. Set `status` to `active` and `enforcementMode` to `live`. Ignore the old `enforcementMode`, which is not reliable for DNS |
| Live firewall | Add a `pending` result for every live gateway. Set `status` to `active`. Removal is safe because OpenShield rules have their own tag or alias |
| Other | Save an empty `gatewayResults` list; it is simulated |

`active` means outstanding but not confirmed, and is never shown as verified. The conversion runs once per block: converted blocks have results, and blocks under "Other" get an empty list.

Gateway resync skips `pending` results. It must not add a rule to a gateway that never confirmed one.

## GatewayEnforcementDetail (Target result)

The existing type is reused for DNS servers. `gatewayId` and `gatewayName` then hold the DNS service ID and name.

| Field | Type | Rule |
|---|---|---|
| `status` | adds `pending` | Set for every selected gateway or DNS server before applying |
| `ruleCreated` | optional boolean, DNS only | Starts as `false` on every new DNS result. Saved as `true` just before OpenShield writes a new rule. Stays `false` when the rule already existed or nothing was written. Missing means the creator is unknown (older blocks only) |
| `detail` | text | Holds the last result or error, never a credential |

Only `rolled_back` confirms removal. `pending`, `applied`, `reconciled` and `failed` still need confirmation. A failed apply is uncertain, not proof that no rule exists. A DNS result with `ruleCreated` set to `false` needs no removal and never causes a write. A DNS result without `ruleCreated` also never causes a write: each removal attempt only reads the server. It becomes `rolled_back` when the server answers and has no block rule for the domain. Otherwise the block stays in `removal_pending` until an administrator closes it.

## Service credential

The existing `service_credentials` row keeps its shape. Its destination is the current URL or SMTP settings of the matching service.

| Change | Result |
|---|---|
| Same destination | Credential kept |
| New destination and new secret | Credential replaced |
| New destination, no new secret | Credential deleted, including the username |
| Service missing after restore | Credential deleted |

For a gateway or DNS server with outstanding blocks, the maintenance guard runs before any of these changes.

## Protected address

Computed at block time and not stored. Sources are described in [configuration](./contracts/configuration.md). Addresses are normalised before comparison, including IPv4-mapped IPv6.
