# Which vulnerability first

"ollama 0.1.0 matches 13 known advisories" is not a task. The finding page puts
the 13 in order and gives each one a reason, a fixed version and, where it is
safe, a command that checks it.

## Get the public lists

The hub downloads nothing by itself. A separate command does it:

```sh
cd /opt/photophore
sudo -u photophore env PHOTOPHORE_DATA=/var/lib/photophore \
  .venv/bin/python scripts/update_intel.py
```

To run it once a day on an appliance, turn the timer on. The installer copies it
and leaves it off:

```sh
sudo systemctl enable --now photophore-intel.timer
```

For Docker, see [Vulnerability lists](https://github.com/Phrourios/photophore/blob/master/deploy/docker/README.md#vulnerability-lists).

| List | Server | Size of the download | Terms |
|---|---|---|---|
| CISA KEV: vulnerabilities that attackers use | `www.cisa.gov` | 2.0 MB | CC0 1.0 |
| EPSS: the chance of use in the next 30 days | `epss.empiricalsecurity.com` | 3.0 MB | Free to use, attribution requested |
| nuclei templates: the CVE index and the tags | `codeload.github.com` | 10.7 MB | MIT, ProjectDiscovery |

Sizes and terms are from 2026-12-23. EPSS scores are by Empirical Security and
the EPSS SIG at [FIRST](https://www.first.org/epss/).

**What the servers learn.** The command always takes the full lists. It opens no
database and sends no CVE, address or version, so a server sees that somebody at
your address downloads a public list, and no more. These requests come from the
command and not from the hub, so they are not in the hub's network ledger. The
command prints what it did, and systemd keeps that in the journal.

**When a download is bad.** The command checks the size, the form, the number of
entries and the date. A list that is not complete, that is less than 80 percent of
the present one, or that is older than the present one does not replace it. Exit
code 0 means that every list was updated, 1 that at least one was not, and 2 that
the command could not run.

**Without internet access.** Download these files on another machine, copy them
to one folder and add `--offline-dir FOLDER`:

- `known_exploited_vulnerabilities.json` from CISA
- `epss_scores-current.csv.gz`, or a dated file such as `epss_scores-2026-12-23.csv.gz`
- `nuclei-templates.tar.gz`, the archive of the `main` branch

## The order

1. A CVE in KEV. Attackers use it now.
2. A CVE with an exploit that you or your team vetted.
3. The EPSS score, highest first.
4. The severity of the advisory.

An advisory can have a GHSA or GO id with the CVE as an alias. The hub joins ids
that name each other, so one flaw is one line. The title of the finding names the
first CVE when it is in KEV, has a vetted exploit, or has an EPSS score of
10 percent or more.

## The severity rule

Each advisory in the finding gets its own severity. The finding has the highest.

| Condition | Change |
|---|---|
| The CVE is in KEV | High. Nothing lowers it |
| Your notes say `vetted`, and KEV or EPSS agrees (EPSS 10 percent or more) | One step up |
| Your notes say `vetted`, and neither agrees | No change |
| Your notes say `dropped`, and every CVE of the advisory is dropped | One step down |
| `dropped`, but KEV has the CVE, or KEV was not checked | No change |
| Your notes say `unvetted` | No change |
| The service is one of your own decoys | Always information |

FIRST names 10 percent as a common EPSS threshold and says that it has no special
authority. A verdict is about an exploit and not about the flaw. That is why
`dropped` cannot lower a CVE that attackers use.

A finding for one CVE with no known package only goes up for KEV. Your notes show
on its page and do not change its severity.

**When the hub applies it.** The severity is stored with the finding, so the page,
the API, the alert and an MCP client all show the same one. The hub works it out
in one function when a new event arrives, when findings are rebuilt, and when one
of these files changes. A CVE that enters KEV therefore raises an open finding
with no new scan, and in production mode it sends an alert. A finding that is
closed stays closed. A finding that you suppressed stays suppressed.

## Not checked is not "no"

A missing file, or a file the hub cannot read, shows as "not checked" with the
reason. So does a KEV or EPSS file older than 7 days and a template file older
than 30 days. The hub still uses what an old list says about a CVE. It does not
use an old list to say that a CVE is absent.

Open "Where this comes from" on the finding page for the age and SHA-256 of each
file.

## The verify command

For a CVE with a nuclei template the page can show a command such as:

```sh
nuclei -id CVE-2024-37032 -u http://192.168.1.20:11434
```

**Run this only on a system that you may test.** The hub never runs it. A
template can send a real exploit, so read it first. Its path in the
[nuclei-templates repository](https://github.com/projectdiscovery/nuclei-templates)
is on the page.

The page shows no command when:

- the template has a tag such as `intrusive`, `dos`, `fuzz`, `bruteforce`,
  `local` or `file-upload`: it can change or stop the service
- the tags are not known
- the finding has no address, or the address is one of your decoys

A tag is what the template's author wrote. A template without such a tag can
still do harm. On 2026-12-23 the index had 5,052 CVE templates, and the page shows
no command for 628 of them.

The page has no links to public exploit code, because nobody checked that code.

## Add your own notes

Your notes, wiki or tracker can add what you know. The hub reads zero or more
exports, each in its own folder in the data folder:

```text
knowledge/my-notes/vuln-knowledge.jsonl
knowledge/my-notes/vuln-knowledge.manifest.json
```

To make one from a CSV file or a Markdown table:

```sh
python3 scripts/export_context_example.py notes.csv --name my-notes \
  --out /var/lib/photophore/knowledge/my-notes
```

```text
| cve | verdict | verdict_date | verdict_by | summary | scanner_path | scanner_safe |
|---|---|---|---|---|---|---|
| CVE-2024-37032 | vetted | 2026-12-20 | sam | Works on 0.1.33 | checks/ollama.py | yes |
```

### The manifest

```json
{
  "schema_version": "1.0",
  "producer": {"name": "my-notes"},
  "generated_at": "2026-12-23T08:00:00Z",
  "counts": {"cve": 1, "context": 0},
  "sha256": "the SHA-256 of vuln-knowledge.jsonl"
}
```

The hub checks the SHA-256 before it reads a record, and refuses a
`schema_version` other than 1.x. `producer` can also have `host` and `root`; the
hub does not show them.

### The records

Each line is one JSON object. The rules are in the JSON Schema file
[vuln-knowledge-1.0.json](schemas/vuln-knowledge-1.0.json) (draft 2020-12), which a
test keeps equal to the parser. The hub also checks that a date is a real date. It
ignores unknown fields, cuts a text at 500 characters and a list at 20 items, and
skips a line that is not valid. The page shows how many lines it skipped and why.

A `cve` record needs `cve`, `verdict`, `verdict_date`, `verdict_by`, `summary` and
`updated_at`. The newest record for a CVE counts.

| Verdict | The page says |
|---|---|
| `unvetted` | Read the source before you run it |
| `vetted`, with a scanner marked safe | Safe verify, and its path |
| `vetted`, with an exploit only | Where it is, and to read it before you run it |
| `dropped` | Who dropped it, when and why |

A `context` record says something about a device: `target` (an address, a MAC or a
host name), `declaration` (`decoy`, `known_device` or `intentional`), `reason`,
`author`, `declared_at` and `expires_at` (a date or `null`). `applies_to` can limit
it to some finding kinds. A record without a reason or an author is skipped.

Notes hold references and paths, never file contents. The hub shows them as text
and opens none of them. They never replace a public fact: the page shows the KEV
mark and the EPSS score beside your verdict. If two exports disagree about a CVE,
the newer record counts and the page names the other. An export older than 90 days
still shows, but it no longer changes a severity.

## What is not in it

- **NVD.** Its yearly files are 261 MB compressed on 2026-12-23, and the file for
  2026 alone is 58 MB. The small "modified" file (4.9 MB) has only recent changes.
  The advisories the hub matches already have a severity, aliases and a fixed
  version.
- **Links to proof-of-concept code.** Nobody checked that code.
- **A promise that a CVE is not used.** KEV lists what CISA knows. EPSS is a
  forecast.
