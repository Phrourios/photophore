# Glossary

The words Photophore uses, and what they mean here. One word, one meaning.
This file holds no implementation details.

- **hub**: the long-running Photophore app the household opens in a browser. It keeps the database, shows pages, and receives events.
- **sensor**: a small program on its own host that watches one thing and pushes what it sees to the hub. A sensor never reads from the hub.
- **event**: one fact a sensor reports, for example "host 192.168.1.5 opened port 9090" or "a client sent a prompt to the decoy". An event has a kind, a severity, a target and a summary.
- **sensor kind**: the job a sensor does: `scanner`, `honeypot`, `dns`, `ai-audit` or `other`. A sensor kind may send only its own event kinds.
- **site**: one protected network, normally one household. Platform data (hosts, events, scans) belongs to the site, not to a user.
- **scan ledger**: the record of every probe the scanner sent, with the reason. It is the proof that a scan stayed inside its scope.
- **scope**: the file that lists the networks and ports a scanner may touch, plus the deny list. Code enforces it; a target outside the scope is refused.
- **decoy**: a fake service that exists only to be touched. The honeypot's decoy LLM API is one.
- **canary**: a unique string placed in a decoy reply or a decoy key. If the string appears anywhere else later, that is evidence of a leak.
- **decoy key**: a fake credential left where an attacker might take it. Its use points back to the decoy.
- **finding**: a condition worth a person's attention, with a severity. Findings come from scan diffs, checks and matches, and the hub shows them on pages.
- **drift**: the difference between one scan and the next: a new host, a new port, a lost authentication check, a new model.
- **observed inventory**: the file the hub writes from the latest scan: hosts, ports, services and AI checks, all labeled as observed, for another tool to import. Its contract is `photophore.observed-inventory`, version 1.0.
- **integration**: another tool that plugs into the hub through a written contract, for example PhrourRepograph or ExploitGraph. Integrations run inside the hub process and never import another tool's code.
- **SEF record**: the Structured Evidence Format record that ExploitGraph returns with each assessment. The hub keeps it as evidence.
- **sanitizer**: the component that strips instructions from untrusted text before a local model reads it, and limits the model to a fixed verdict.
- **analyst**: the local model that reads findings and drafts summaries. It is advisory; it never acts on its own.
- **household vs user**: personal modules (Drop, Opt-out, Watch, Ledger) hold one person's data. Platform modules (network, deception) hold the household's data. Admins read platform data; a signed-in user cannot.
