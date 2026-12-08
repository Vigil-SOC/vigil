# Sign-in values in model input

Every prompt Vigil sends to a model provider is masked of sign-in values first: a value reads `[redacted credential]` wherever a model saw it. The agent layer and the Python paths (triage, AI insights, the investigation brief, the drafting generators, document condensing, hunt claims and the skill test) mask from one list, `core/llm/credentials.json`, so text masked by one is left unchanged by the other.

## What is masked

- A value under a credential's name: `password`, `passwd`, `secret`, `api_key`, `access_token`, `authorization`, `cookie`, `private_key` and the like, and any name ending in `password`, `passwd`, `secret`, `token` or `apikey` (`DB_PASSWORD`, `GITHUB_TOKEN`). Case, `-` and `_` don't matter. The same names written inside text (JSON, a Python dict, `name=value` in a command line or query string) count too.
- Values recognised by their shape, under any name: `Bearer` values, `Authorization`, `Cookie` and `X-Api-Key` headers, private key blocks, JWTs, and the key formats of common providers (GitHub, Slack, OpenAI-style `sk-`, Google, GitLab, Stripe, npm, Hugging Face, SendGrid and others).
- The password in `scheme://user:password@host`. The scheme, user and host stay.

## What is kept

Addresses, hosts, accounts, hashes, ARNs, event text and AWS access key IDs (`AKIA…`, `ASIA…`) stay readable, as do paging and idempotency values the model has to pass back (`next_token`, `page_token`, `continuation_token`, `client_token`, `idempotency_token`) and names such as `token_count`, `max_tokens` and `password_changed_at`. A `pwd` that is a working directory is a path and stays.

## Things to know

- There is no setting. Masking is always on.
- Only the copy that goes to the model is masked. Findings, chats, documents, prompts, skills and the interaction log keep what was written, and records written before this change are not rewritten.
- A credential written into a prompt or a skill reaches the model as the marker. Give tools their credentials in their own configuration, not in a prompt.
- A drafting call about code or an auth template (`Authorization: Bearer ${TOKEN}`) may produce the marker in what it drafts.
- A finding's description is masked before it is cut to length in the triage prompt and the investigation brief, so a value that straddles the cut is masked whole.
