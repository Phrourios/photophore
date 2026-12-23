# What-if on a case

Dated design note, 2026-12-23. Not started, and not in a release plan.

## The question

A case tells you what is wrong. It does not tell you what to do first. You have three fixes and time for one:
isolate the host, block the port or install the update. You want to compare them before you act.

## The proposal

Show the comparison on the case page, next to the evidence.

1. You choose one or more actions on a case.
2. A simulator applies them to a copy of the asset graph.
3. The case shows what changes, the assumptions and the time of the data.

The simulation belongs in [Watchpost](https://github.com/Phrourios/Watchpost), which has What-If scenarios
already. Photophore sends it observed facts and shows the answer. The case keeps the result as a note.

## Rules

- **Photophore stays read-only.** It observes and alerts. A chosen action is a plan for a person.
- **A plan closes nothing.** A finding closes when a check proves the fix. See
  [How findings close](../FINDINGS-LIFECYCLE.md).
- **A result is a simulation.** The page shows its assumptions and never calls the score a probability.
- Any later write to another system needs its own decision and an audit entry for each write.

## What is missing

| Gap | Why it matters |
|---|---|
| Links between hosts | Photophore stores addresses, ports and findings. A spread model needs to know what can reach what |
| Stable identity | An asset is one address. A device with a new address is a new asset. Match the MAC address, then the hostname |
| A contract with Watchpost | No tie-in exists yet |

Stable identity is useful without the rest, so build it first.

## Checks for the first build

- The result for "now" equals the state on the page.
- Applying an action twice equals applying it once.
- The same input gives the same result.
- A shorter forecast is the first part of a longer one.
- A graph with a cycle or with no links gives a valid result.
