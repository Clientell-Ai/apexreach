# apexreach: which Apex can your agents reach, and does it run in system mode?

apexreach reads a Salesforce source tree and lists the Apex classes an agent can reach, directly or through helpers. For each class it shows the sharing keyword, the API version, whether database statements run in user mode or system mode, and the objects touched. It ranks findings by risk, including relevant triggers, and gives a plain fix for each.

It is read-only. It does not call an org unless you run `retrieve`, and that only reads metadata. Your files stay on your machine. The same engine runs in the browser (`src/browser.ts`) on pasted or uploaded files.

## Why it exists

From API 67.0 (Summer '26), plain SOQL, SOSL, DML and `Database` calls run in user mode. A class with no sharing keyword means `with sharing`. `WITH SECURITY_ENFORCED` no longer compiles. Classes saved at API 66 or older keep the old rules: plain statements run in system mode and skip object and field permissions. A service agent runs as one agent user for every customer, so each old class an action reaches is a way around the permissions of the person asking.

Sources: [Summer '26 Architect highlights](https://www.salesforce.com/blog/summer-26-release-architect-highlights/), [SF Updates on API v67](https://sfupdates.com/summer-26/apex-security-user-mode-default/).

## Quickstart

```bash
git clone <repo> apexreach && cd apexreach
npm ci && npm run build         # builds the CLI (Node 22+)
node dist/cli.mjs scan examples/fake-org
node dist/cli.mjs scan ./force-app --entry invocable,rest,aura --md report.md
node dist/cli.mjs scan ./force-app --fail-on high      # exit 1 in CI
node dist/cli.mjs retrieve --target-org my-dev-alias    # needs the sf CLI
```

The npm package is not published yet.

For manual retrieval, pass `--api-version 67.0` to `sf project retrieve start` for now. Structured API 68 agent targets are not supported.

## Entry points

| Source | What apexreach reads |
| --- | --- |
| `GenAiFunction` | `invocationTargetType` `apex` (class), `flow` (follows `actionCalls` of type apex and subflows), `generatePromptResponse` (apex:// grounding in `GenAiPromptTemplate`) |
| `GenAiPlugin`, `GenAiPlannerBundle`, `Bot` | which functions belong to which agent. `Bot` type `ExternalCopilot` is a service agent, `InternalCopilot` an employee agent. Otherwise the agent type is unknown (use `--agent-type`) |
| Agent Script `.agent`, `AiAuthoringBundle`, API 68 `AiAgentDefinition` and `AiAgentDefinitionVersion` | text search for literal `apex://` and `flow://` targets only |
| `--entry invocable,rest,aura` | every `@InvocableMethod`, `@RestResource`, `@AuraEnabled` class. Use it when agent metadata is not retrieved or other agents call over the API |

## How the mode is worked out

The class that holds the statement decides.

| Class API version | Plain statement | Sharing keyword omitted |
| --- | --- | --- |
| 67 and later | user mode | `with sharing` |
| 66 and earlier | system mode (object and field permissions skipped) | takes the caller's sharing. At an entry point it normally runs without sharing, but an `@AuraEnabled` entry uses `with sharing` |

- An explicit `WITH SYSTEM_MODE`, `AccessLevel.SYSTEM_MODE` or `as system` is system mode at any version. At 67 that is the risk signal. At 67 `without sharing` alone did not bypass sharing in a live probe.
- `WITH SECURITY_ENFORCED` at 67 is a compile error and is flagged as one. Salesforce rejected it on deploy in our live check.
- A v67 caller does not protect you from a v66 `without sharing` helper, so apexreach follows helpers.
- A flow with run mode `SystemModeWithoutSharing` makes the Apex it calls run without sharing when that Apex inherits.
- `Security.stripInaccessible` lowers the system-mode read score only when all detected system-mode reads pass their results to it and there are no system-mode writes. It is partial cover, never credit for writes.

## Risk score

0 to 100. Entry type (service agent 30, unknown agent 25, employee agent 18, API 10), plus without sharing in effect (20), system-mode DML (20) or reads (10), sensitive-looking fields (15) or objects (8), a query filter taken from caller input (10), a compile blocker (30). Levels: critical 75+, high 55+, medium 35+, low 15+, info.

## Limits

- Dynamic Apex (`Type.forName` with a computed name) is not followed. Literal names are.
- Every implementation of a reached interface or virtual class counts as reachable. That can over-report.
- Triggers are listed, not followed. The trigger's own API version decides: below 67 it runs in system mode and escalates even a user-mode action (measured in a scratch org). apexreach lists every trigger below 67 on an object that reached code writes. At 67 and later it only notes the trigger. Handler classes a trigger calls are not followed.
- The parser reads text. Rare syntax can hide a statement. Counts of files found, parsed and failed are in every report.
- References to classes outside the input, including managed packages, are not followed. Their behavior is unknown, not safe. When scanning pasted code, include the helpers and their API versions to scan beyond the entry class.
- An inner class with no keyword follows its own rules. It does not take the outer class keyword.
- apexreach reads the bot user name from Bot metadata. It does not read that user's permissions. Check the bot user's permission sets in the org.
- Agent metadata (GenAi types, Bot) is not available in every org. Scratch orgs without Agentforce cannot retrieve it. When no agent metadata is found, apexreach prints a hint to re-run with `--entry invocable,rest`.

## Closest tool

[Agent Blast Radius](https://github.com/aksumustafa1625/agent-blast-radius) (MIT) is the closest tool we found. apexreach is not the first in this area. It focuses on the user-mode and sharing change at API 67 and a ranked fix list for the Apex an agent can reach.

## Layout

`src/core` has the engine with no Node imports. `src/browser.ts` exports it for a web page. `src/cli` has the command line. `examples/fake-org` is the test org. See `docs/`.

Apache-2.0. See `THIRD_PARTY_NOTICES.md`.
