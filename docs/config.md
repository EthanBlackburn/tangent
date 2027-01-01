# Editing tangent.yaml by hand

`tangent init cloud` writes the whole pipeline for your cloud and SaaS audit logs to tangent.yaml, and asks nothing. Its flags say what goes in:

```bash
tangent init cloud                                # the pipeline, with no source yet
tangent init cloud --sources cloudtrail,github    # with those two watched
tangent init cloud --sources okta --model glm-4.7-flash   # a model server of your own
tangent init cloud --sources okta --model qwen3.5:122b,glm-4.7-flash   # its judge, then its reviewer
```

| flag | names | without it |
|---|---|---|
| `--sources` | what to watch, one or more of `cloudtrail`, `github`, `okta`, `google_workspace`, `supabase` | the pipeline has no source yet |
| `--model` | a model on a server of your own at `http://localhost:8080/v1`, which tangent does not start, by the exact name the server takes: one name judges and reviews, and two with a comma are the judge's, then the reviewer's | Tangent Qwen3.6 REAP judges and reviews, on a server tangent starts with `tangent watch` (a Mac with an M1 or later and 16 GB of memory) |

Either way the model is on this machine, so no record leaves it.

Init writes over nothing, so the flags are for a new file. This page is how to change one already written: to add or take out a source, and to change who serves the models.

Every block below is what init writes, with its indentation: paste it as it is. To check an edit, `tangent config --config tangent.yaml` loads the file and prints it, or says what is wrong with it. A plugin the file names is fetched, and its build's attestation checked, the first time `tangent replay` or `tangent watch` reads the file.

## Watch another source

A source is in four places in the file:

1. Its node, under `sources:`.
2. Its plugin, under `plugins:`, beside the other sources' plugins.
3. Its plugin's name in three `inputs` lists: `baseline_builder`'s and `baseline_renderer`'s under `plugins:`, and `lake`'s under `sinks:`. With CloudTrail and GitHub watched, each is `inputs: [cloudtrail, github]`.
4. Its rows, under `inference.judge.encoding.sources:`. A row is named for the `source` value its records carry, which is not always the plugin's name.

To stop watching a source, take it out of the same four places. A file written with no source has `{}` where its nodes and rows go, and `(none yet)` where its plugin goes: put the blocks in their place. The order of the nodes does not matter.

The comment at the top of the file says what it watches, who serves the models, where the records go to be judged and how to run it. Nothing reads it: bring it up to date for whoever opens the file next.

`tangent replay --config tangent.yaml --from 1d` reads CloudTrail's past and no other source. `tangent watch --config tangent.yaml` reads the others from an hour back and as it happens, and CloudTrail too once `queue_url` names the SQS queue the trail's bucket notifies.

### AWS: CloudTrail

It reads from the environment:

- `AWS_PROFILE`: the AWS profile that reads CloudTrail; `default` when unset

Its node, under `sources:`:

```yaml
  aws_audit:                     # AWS: CloudTrail
    type: cloudtrail
    profile: "${AWS_PROFILE:-default}"   # the AWS profile (~/.aws/config) that reads CloudTrail; EDIT to name another
    region: us-east-1            # for looking up its credentials; replay reads every region
    queue_url: ${CLOUDTRAIL_QUEUE_URL}   # for `tangent watch`: the SQS queue the trail's bucket notifies; replay needs none
```

Its plugin, under `plugins:`:

```yaml
  cloudtrail:
    inputs: [aws_audit]
    module_type: rust
    prebuilt: { repo: EthanBlackburn/tangent, workflow: .github/workflows/attest-packs.yml }
```

Its name in the three `inputs` lists: `cloudtrail`.

Its rows, under `inference.judge.encoding.sources:`:

```yaml
        cloudtrail:
          principal: [_norm.actor, userIdentity.arn]
          time: [eventTime, ts]
          keep: [eventName, requestParameters, responseElements, errorCode, errorMessage, userIdentity.mfaAuthenticated, additionalEventData.MFAUsed, _facts.root, _facts.world_open]
```

### GitHub: an organization's audit log

It reads from the environment:

- `GITHUB_ORG`: the organization's login
- `GITHUB_TOKEN`: a token with read:audit_log

Its node, under `sources:`:

```yaml
  github_audit:                  # GitHub: the organization's audit log
    type: github_audit
    org: ${GITHUB_ORG}           # the organization's login
    token: ${GITHUB_TOKEN}       # a token with read:audit_log
```

Its plugin, under `plugins:`:

```yaml
  github:
    inputs: [github_audit]
    module_type: rust
    prebuilt: { repo: EthanBlackburn/tangent, workflow: .github/workflows/attest-packs.yml }
```

Its name in the three `inputs` lists: `github`.

Its rows, under `inference.judge.encoding.sources:`:

```yaml
        github_audit:
          principal: [_norm.actor, actor]
          time: ["@timestamp", created_at, ts]
          keep: [action, repo, visibility, permission, programmatic_access_type, token_scopes, operation_type]
```

### Okta: the System Log

It reads from the environment:

- `OKTA_ORG_URL`: the org's address, https://acme.okta.com
- `OKTA_API_TOKEN`: an API token

Its node, under `sources:`:

```yaml
  okta_audit:                    # Okta: the System Log
    type: okta
    org_url: ${OKTA_ORG_URL}     # https://acme.okta.com
    token: ${OKTA_API_TOKEN}
```

Its plugin, under `plugins:`:

```yaml
  okta:
    inputs: [okta_audit]
    module_type: rust
    prebuilt: { repo: EthanBlackburn/tangent, workflow: .github/workflows/attest-packs.yml }
```

Its name in the three `inputs` lists: `okta`.

Its rows, under `inference.judge.encoding.sources:`:

```yaml
        okta:
          principal: [_norm.actor, actor.alternateId]
          time: [published, ts]
          keep: [eventType, outcome, target, authenticationContext.credentialType, securityContext.isProxy, debugData.threatSuspected]
```

### Google Workspace: login, token, Drive and admin activity

It reads from the environment:

- `GOOGLE_APPLICATION_CREDENTIALS`: a service account's key file, with domain-wide delegation
- `GOOGLE_ADMIN_EMAIL`: the admin the service account acts as

Its node, under `sources:`:

```yaml
  workspace_audit:               # Google Workspace: login, token, Drive and admin activity
    type: google_workspace
    credentials_file: ${GOOGLE_APPLICATION_CREDENTIALS}   # a service account's key file, with domain-wide delegation
    subject: ${GOOGLE_ADMIN_EMAIL}                         # the admin it acts as
```

Its plugin, under `plugins:`:

```yaml
  google_workspace:
    inputs: [workspace_audit]
    module_type: rust
    prebuilt: { repo: EthanBlackburn/tangent, workflow: .github/workflows/attest-packs.yml }
```

Its name in the three `inputs` lists: `google_workspace`.

Its rows, under `inference.judge.encoding.sources:`:

```yaml
        google_workspace:
          principal: [_norm.actor, actor.email]
          time: [id.time, ts]
          keep: [events]
```

### Supabase: a project's Auth log

It reads from the environment:

- `SUPABASE_PROJECT_REF`: the project's reference
- `SUPABASE_ACCESS_TOKEN`: an access token that can read its logs

Its node, under `sources:`:

```yaml
  supabase_auth:                 # Supabase: a project's Auth log
    type: supabase
    project_ref: ${SUPABASE_PROJECT_REF}   # Project Settings, General
    token: ${SUPABASE_ACCESS_TOKEN}        # Account, Access Tokens
```

Its plugin, under `plugins:`:

```yaml
  supabase:
    inputs: [supabase_auth]
    module_type: rust
    prebuilt: { repo: EthanBlackburn/tangent, workflow: .github/workflows/attest-packs.yml }
```

Its name in the three `inputs` lists: `supabase`.

Its rows, under `inference.judge.encoding.sources:`:

```yaml
        supabase:
          principal: [_norm.actor, auth_event.actor_username]
          time: [ts]
          keep: [log, auth_event.action, auth_event.traits.provider, auth_audit_event.action, path, status, error]
```

## Have other models judge and review

The entries under `models:` say who serves the models, and two nodes under `inference:` say how each is asked: `judge` reads every record, and `reviewer` settles what the judge flagged. A server's lines are in four places:

- Under `models:`, in `judge`, the lines above `timeout_ms: 90000`.
- Under `models:`, in `reviewer`, the lines above `timeout_ms: 120000`.
- Under `inference:`, in `judge`, the lines between its `model:` line and `prompt_file: judge.md`.
- Under `inference:`, in `reviewer`, the lines between its `model:` line and `prompt_file: review.md`.

Replace those lines with the blocks below, and leave the rest as it is. For another model, change the `model` line under `models:`, which is all `--model` does: the judge's entry for its first name, the reviewer's for its second. A block is whole: a line the old one had and the new one has not goes. judge.md, judge.schema.json and review.md, beside the file, are the same whoever serves the models.

The second pair below is one model on one server, and has one entry under `models:` where the first has two: its section says what else changes.

### A model on this machine judges and reviews (llama-server, mlx_lm.server, Ollama, vLLM)

`--model <name>` writes this, with the name in place of the two lines marked EDIT. Start the model's server before tangent. Nothing leaves the machine.

The judge's model, under `models:`:

```yaml
    url: http://localhost:8080/v1   # llama-server, mlx_lm.server or vLLM; Ollama is http://localhost:11434/v1
    model: glm-4.7-flash         # EDIT to the name your server gives its model
```

The reviewer's model, under `models:`:

```yaml
    url: http://localhost:8080/v1
    model: glm-4.7-flash         # EDIT, as the judge's
```

The judge's lines, under `inference:`:

```yaml
    max_tokens: 200              # per record
    temperature: 0.7
    extra:
      top_p: 0.95
      chat_template_kwargs: { enable_thinking: false }   # no thinking: the reply is the answer
```

The reviewer has no lines of its own under `inference:`: take out the ones that were there.

### Tangent Qwen3.6 REAP judges and reviews on this Mac, on a server tangent starts (Magnitude)

Init writes this without `--model`. The judge and the reviewer are one model, so `models:` holds one entry, `inkling`, in place of `judge` and `reviewer`, and both nodes under `inference:` say `model: inkling`. `tangent watch` starts the server (`serve`), waits until it answers and stops it after. It needs an Apple Silicon Mac (M1 or later) with 16 GB of memory or more.

Magnitude and the model are tangent's own copies, under its cache: a Magnitude of yours, and its models, are neither used nor changed. Init offers to download them, and `tangent model fetch` does it at any time: Magnitude 0.3.60, its release's archive checked against its SHA-256, and the model (6.1 GB, REAP-pruned `v7` 48k-vocab Qwen3.6-35B-A3B `K=64` Q4_K_M) paired with its 461 MB all-6-layer sliding-window DFlash2 speculative drafter, which that Magnitude pulls from Hugging Face and tangent checks against the SHA-256 digests of the builds it was measured with. A fetch that was stopped goes on where it was.

Installing the two is one thing, whoever asks for it: `tangent model fetch`, init, the app's first run, or the watch `tangent up` starts, which installs what is missing before it watches. One install runs on a machine at a time, and a second that is asked for waits for the first. `tangent model status` says where it stands (`--json` for `state`: `absent`, `fetching` with `have` of `total` bytes, `ready`, or `failed` with its `error`), and `tangent status --json` has the same under `model.install`. Magnitude serves once on a computer, at one port: while a Magnitude of yours is serving, tangent's cannot start, and the install says so.

Nothing leaves the machine: all inference runs locally through Magnitude's Metal engine.

The whole of `models:`:

```yaml
  inkling:
    url: http://127.0.0.1:10100/inference/v1
    api_key: local
    model: "hf:ethanblackburn/tangent-qwen36-reap-gguf/qwen36-k64-v7-v48k-telegraphic-q4_k_m.gguf"
    timeout_ms: 600000           # ten minutes a request: a long prompt, or a review that thinks
    retries: 2
    # `tangent watch` starts this server, waits until it answers and stops it
    # after; one already answering at `url` is used and left running.
    serve:
      # tangent's own Magnitude, where `tangent model fetch` keeps it
      command: ["${HOME}/.cache/tangent/models/magnitude-home/.magnitude/cli/0.3.60/magnitude", serve]
      env:
        # a home of its own: a Magnitude of yours is neither used nor in the way
        HOME: "${HOME}/.cache/tangent/models/magnitude-home"
```

The judge's lines, under `inference:`, and its `batch_bytes` there is `32000`:

```yaml
    max_tokens: 500              # per record
    temperature: 0.7
    extra:
      top_p: 0.95
      reasoning_effort: none       # no thinking: the reply is the answer
```

And the reviewer's, under `inference:` too:

```yaml
    extra:
      reasoning_effort: none       # no thinking, as the judge: this model, thinking, returns turns with no query and no report
```
