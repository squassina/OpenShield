# Plan: Anti-Slop Branch B audit follow-through + Branch C readiness

Status: plan (not yet implemented). Scope: the audit findings from the anti-slop
Branch B review and the Branch C "ready for autonomous agents?" checklist.
Prior work: `strict: true` is already in `tsconfig.json` (done 2025).

## Branch B — findings to resolve (owner: operator)

| # | Finding | Action | Layer |
|---|---|---|---|
| B1 | No strict mode (`tsconfig.json`) | ✅ done | config |
| B2 | `issues.md` one-line note: "quando dá erro, as credenciais são apagadas" (pt-BR: on error, credentials are erased) | Investigate the actual error path in `server/credentials.ts` / `server/persistence.ts`; fix root cause; move the finding into a tracked issue (or delete `issues.md`) | bugfix |
| B3 | `PLAN.md` vs `specs/001-harden-security-containment/plan.md` — two sources of truth | Pick one canonical roadmap (lean: `PLAN.md` is the live roadmap; `specs/001.../plan.md` stays the historical feature record). Delete or restate duplicate sections after pick | prose |
| B4 | `package.json` name `react-example` — scaffold leftover | Rename to `openshield` (verify `npm ci`/build stay green) | config |
| B5 | No ESLint/Prettier — `npm run lint` is only `tsc --noEmit` | Add ESLint flat config (recommended: `eslint` + `typescript-eslint`, no new dep if avoidable) OR rename script to `typecheck`. Keep one command CI already runs; do not add CI jobs | lint |
| B6 | No `AGENTS.md` / feature map / repeated-op CLIs | One `AGENTS.md` with: repo layout (src / server / specs / tests), commands, branch rules. Feature map: one row per screen/flow (Visão Geral, Gateway, Incidentes, Policies, Settings, DNS) in the team's vocabulary | docs |

## Branch C — readiness rows (evidence)

| Row | Evidence | Status |
|---|---|---|
| Lint, types, boundary checks in CI and block merges | `.github/workflows/ci.yml` runs lint → test → build → Python suite | ✅ (lint = tsc; see B5) |
| Agent can launch the app and drive it | CLI exists (`npm run dev`, `scripts/check-openwrt.ts`); app is a React+Express app; no agent-driveable browser check documented | ❌ add verification artifact: `npm run build` + `npm test` output in CI log as artifact |
| Feature map in team vocabulary | `README.md` (30k chars) + `PLAN.md` | ❌ no feature map; add to `AGENTS.md` (B6) |
| Repeated agent operations wrapped in tested CLIs | `scripts/check-openwrt.ts`; `tests/helpers/testServer.ts` | ⚠️ `npm test`, `npm run lint` exist; no `npm run check` single command — add `check` script (lint+test+build) |
| Each change arrives with a verification artifact | CI runs build+tests | ⚠️ tests pass but no artifact review step; keep as-is, note CI log as the artifact |

## Order of execution (proposed)

1. B2 (bugfix, highest functional value) — reproduce error path, fix root cause, regression test.
2. B4 (one-line config rename) — mechanical, verify build.
3. B3 (roadmap dedup) — after B2 lands, decide canonical roadmap; delete duplicate after sign-off.
4. B5 (lint) — add ESLint flat config, wire `npm run lint`, decide CI gate stays same command.
5. B6 (docs) — `AGENTS.md` + feature map; B6 (CLI) — add `check` script; no new deps.

## Explicit non-goals

- No new dependencies beyond B5's ESLint if it proves necessary.
- No new spec files beyond this plan.
- No boundary-enforcement lint rule (import-boundary test) yet — B6 docs first; enforce later if it recurs.
- No `.github` changes except keep CI green.

## Acceptance

- `npm run lint && npm test && npm run build` green at each step.
- B2 ships with a regression test.
- `AGENTS.md` exists with the feature map; `npm run check` is one command.
