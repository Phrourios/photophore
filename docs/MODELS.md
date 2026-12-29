# Models

The **Models** page lists the model artifacts that host sensors reported and
whether each one is approved. It answers one question: is this the model I
approved? It stores hashes and header metadata only. It never stores template
text, tensor bytes, prompts, credentials or file contents.

## Turn on the model walk

The host sensor walks configured model directories when `model_dirs` is set in
`/etc/photophore-host-sensor/host.toml`:

```toml
[host]
model_dirs = ["/srv/models", "/var/lib/ollama/.ollama/models"]
model_watch_max = 500
model_max_bytes = 274877906944
```

`model_watch` turns on when `model_dirs` is not empty. It can also be set
explicitly. Directories must be absolute and without `..`. The walk follows no
symlinks and skips `.git`, `node_modules`, `__pycache__` and `.cache`. It stops
after `model_watch_max` files. A file larger than `model_max_bytes` is reported
with an error and is not hashed. The default cap is 256 GiB.

Files ending in `.gguf`, `.safetensors` or `.onnx` are read. A directory with
`model_index.json` is a diffusers artifact. Adjacent `adapter_config.json` and
adapter model files mark an adapter.

The first pass hashes each new or changed file once. Later passes reuse the
stored hash while size, modification time, inode and known sidecars are
unchanged. Each artifact is sent again once a day so the hub copy stays fresh.
A 50 GB file is hashed one time; the read uses the host sensor's ordinary
process priority.

## What the page shows

For each host and path, the page shows:

- format, model id, size, quant type and adapter count;
- the whole-file SHA-256, chat template SHA-256 and config SHA-256 when
  present;
- the approval state, approver and time;
- the current model findings for that artifact.

An error from a malformed, truncated or oversized artifact is shown in place of
the hashes. A file with an error cannot be approved.

## Approval

Open **Approve current hashes** on a row after you compare the hashes with a
source you trust. The hub saves the digest, template hash, config hash, quant
type, tensor count and adapter hashes in the `model_approvals` table. The row
is signed with an HMAC derived from the hub secret. A row whose signature does
not verify is treated as unapproved. Every approval and unapproval writes an
audit row (`model.approved` or `model.unapproved`).

The sensor reports `model.artifact` events with severity `info` while an
artifact is unapproved. While the site is in learning, an unapproved artifact
opens no finding. In production an unapproved artifact opens one high
`model.changed` finding.

## Findings

After approval, the hub compares each new report with the approved row:

| Code | Severity | Opens when |
|---|---|---|
| `model.changed` | high | The whole-file SHA-256 differs from the approved digest and no specific code below explains it, or the file cannot be read |
| `model.template-changed` | high | The chat template SHA-256 differs from the approved hash |
| `model.config-changed` | medium | The config SHA-256 differs from the approved hash |
| `model.quant-changed` | medium | The quant type or tensor count differs from the approved value |
| `model.adapter-unapproved` | high | An adapter hash is not in the approved adapter list |

A specific template, config, quant or adapter change opens its own code
without a duplicate generic `model.changed` finding. Approving a changed
artifact closes its findings by itself. Suppressing one code does not suppress
another, and the normal finding decision flow is unchanged.

## Limits

- It checks file bytes and header metadata, not runtime behavior. A matching
  hash does not prove a model is safe or that it can be triggered.
- Safetensors template and config hashes come from sibling
  `tokenizer_config.json` and `config.json` files. A change to another sidecar
  outside those files is not compared.
- Diffusers artifacts hash `model_index.json`; tensor shards are not walked.
- Signature bundles, deployed-service mismatch, ML-BOM export and static
  checks are later tickets in
  [AI integrity design](design/ai-integrity.md).
- The host sensor hashes whole files only for supported extensions. Other
  model formats are not reported.
