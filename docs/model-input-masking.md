# Sign-in values in model input

Every prompt Vigil sends to a model provider is masked of sign-in values first: a value reads `[redacted credential]` wherever a model saw it. The agent layer and the Python paths (triage, the investigation brief, the drafting generators, document condensing, hunt claims and the skill test) mask from one list, `core/llm/credentials.json`, so text masked by one is left unchanged by the other.

## What is masked

- A value under a credential's name: `password`, `passwd`, `secret`, `api_key`, `access_token`, `authorization`, `cookie`, `private_key` and the like, and any name ending in `password`, `passwd`, `secret`, `token` or `apikey` (`DB_PASSWORD`, `GITHUB_TOKEN`). Case, `-` and `_` don't matter. The same names written inside text (JSON, a Python dict, `name=value` in a command line or query string) count too.
- Values recognised by their shape, under any name: `Bearer` values, `Authorization`, `Cookie` and `X-Api-Key` headers, private key blocks, JWTs, and the key formats of common providers (GitHub, Slack, OpenAI-style `sk-`, Google, GitLab, Stripe, npm, Hugging Face, SendGrid and others).
- The password in `scheme://user:password@host`. The scheme, user and host stay.

## What is kept

Addresses, hosts, accounts, hashes, ARNs, event text and AWS access key IDs (`AKIA…`, `ASIA…`) stay readable, as do paging and idempotency values the model has to pass back (`next_token`, `page_token`, `continuation_token`, `client_token`, `idempotency_token`) and names such as `token_count`, `max_tokens` and `password_changed_at`. A `pwd` that is a working directory is a path and stays.

## Things to know

- Sign-in values are always masked; no setting turns that off. Personal data is masked only when its setting is on (below).
- Only the copy that goes to the model is masked. Findings, chats, documents, prompts, skills and the interaction log keep what was written, and records written before this change are not rewritten.
- A credential written into a prompt or a skill reaches the model as the marker. Give tools their credentials in their own configuration, not in a prompt.
- A drafting call about code or an auth template (`Authorization: Bearer ${TOKEN}`) may produce the marker in what it drafts.
- A finding's description is masked before it is cut to length in the triage prompt and the investigation brief, so a value that straddles the cut is masked whole.

## Personal data

An install-wide setting, **Settings → AI models → Personal data in model input → Mask personal data**, also masks three kinds of personal data. It is off by default and needs `platform.write` to change. It is stored in `system_config` as `llm.personal_data_masking` (`GET`/`PUT /api/ai/personal-data-masking`), each change on the audit trail. The agent layer reads it through the one-row view `agent_personal_data_masking`, so its database login sees no other install setting. The types are in `core/llm/personal_data.json`, beside the credential list, and both layers read it.

| Type | Matches | Becomes |
|---|---|---|
| Payment card | 13–19 digits, optionally grouped by spaces or dashes, that pass the Luhn check and start with a card brand's prefix at that brand's length (Visa, Mastercard, American Express, Discover, JCB, Diners Club, UnionPay) | `[PAYMENT-CARD]` |
| IBAN | Two capital letters for the country, two check digits and the account part, with or without spaces, at that country's IBAN length, passing the ISO 7064 mod-97 check | `[BANK-ACCOUNT]` |
| US social security number | The dashed form `AAA-GG-SSSS` only, never area 000, 666 or 900–999, group 00 or serial 0000 | `[US-SSN]` |

- Usernames, email addresses, IP addresses and hostnames stay readable, as do hashes, GUIDs and timestamps: a digit run that is part of a longer letter-and-digit token is never a card, and a 13-digit epoch-millisecond timestamp has no card prefix. A number that fails its check stays as written.
- There is no passport type and no plain bank account number type: they have no checksum or distinct shape, and a pattern for them would catch hashes, ticket IDs and serial numbers in log text.
- It covers every place sign-in values are masked: agent tool results where they enter a run (so the run's stored record holds the marker too), the rest of an agent's model input, and the Python model calls. Each masked value counts in a tool call's `redacted` count.
- A change reaches the Python paths and the agent within about ten seconds; nothing restarts. An agent turn already under way keeps the setting it started with.
- Only new model input and new tool results are masked. Findings, chats, documents and records stored before the change keep what was written; switching it off does not bring masked values back into a run's record.
- A frame recorded with it on carries `personal: true`, so a replay masks what it rebuilds the same way.
- Masking text already masked leaves it unchanged.
