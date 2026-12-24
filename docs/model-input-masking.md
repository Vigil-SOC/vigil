# Sign-in values in model input

Every prompt Vigil sends to a model provider is masked of sign-in values first: a value reads `[redacted credential]` wherever a model saw it. The agent layer and the Python paths (triage, the investigation brief, the drafting generators, document condensing, hunt claims and the skill test) mask from one list, `core/llm/credentials.json`, so text masked by one is left unchanged by the other.

## What is masked

- A value under a credential's name: `password`, `passwd`, `secret`, `api_key`, `access_token`, `authorization`, `cookie`, `private_key` and the like, and any name ending in `password`, `passwd`, `secret`, `token` or `apikey` (`DB_PASSWORD`, `GITHUB_TOKEN`). Case, `-` and `_` don't matter. The same names written inside text (JSON, a Python dict, `name=value` in a command line or query string) count too.
- Values recognised by their shape, under any name: `Bearer` values, `Authorization`, `Cookie` and `X-Api-Key` headers, private key blocks, JWTs, and the key formats of common providers (GitHub, Slack, OpenAI-style `sk-`, Google, GitLab, Stripe, npm, Hugging Face, SendGrid and others).
- The password in `scheme://user:password@host`. The scheme, user and host stay.

## What is kept

Addresses, hosts, accounts, hashes, ARNs, event text and AWS access key IDs (`AKIA…`, `ASIA…`) stay readable, as do paging and idempotency values the model has to pass back (`next_token`, `page_token`, `continuation_token`, `client_token`, `idempotency_token`) and names such as `token_count`, `max_tokens` and `password_changed_at`. A `pwd` that is a working directory is a path and stays.

## Things to know

- There is no setting for sign-in values. Their masking is always on. Personal data has its own setting, below.
- Only the copy that goes to the model is masked. Findings, chats, documents, prompts, skills and the interaction log keep what was written, and records written before this change are not rewritten.
- A credential written into a prompt or a skill reaches the model as the marker. Give tools their credentials in their own configuration, not in a prompt.
- A drafting call about code or an auth template (`Authorization: Bearer ${TOKEN}`) may produce the marker in what it drafts.
- A finding's description is masked before it is cut to length in the triage prompt and the investigation brief, so a value that straddles the cut is masked whole.

# Personal data in model input

An install-wide setting, **off by default**, masks payment card numbers, bank account numbers (IBANs) and US social security numbers in log text before a model reads it. It rides the masking above: the same agent and Python paths, and an agent's tool results as they enter the run, so the run's stored record holds the placeholder too. The types are one list, `core/llm/personal_data.json`, read by both languages.

Switch it in the console under **Settings → AI models → Personal data in model input**, or with `PUT /api/ai/personal-data-masking` and `{"enabled": true}`. Changing it needs `platform.write`, and each change is written to the audit trail. The value is the `system_config` row `llm.personal_data_masking`.

## What each type matches

| Type | Placeholder | Masked when |
| --- | --- | --- |
| Payment card | `[PAYMENT-CARD]` | 13 to 19 digits, run together or in groups split by spaces or dashes (4-4-4-4 and the like, or Amex's 4-6-5), that pass the Luhn check **and** start with a card brand's prefix at that brand's length: Visa 4, Mastercard 51–55 and 2221–2720, Amex 34 and 37, Discover 6011, 644–649 and 65, Diners Club, JCB 3528–3589 and UnionPay 62. |
| IBAN | `[BANK-ACCOUNT]` | A country code, two check digits and the account part, with or without spaces, at that country's IBAN length, that pass the ISO 7064 mod-97 check. Letters must be upper case. |
| US SSN | `[US-SSN]` | Only the dashed form `AAA-GG-SSSS`, without area 000, 666 or 900–999, group 00 or serial 0000. |

A number joined to letters, digits or a dash on either side (a hash, a GUID, a ticket id) is never masked, nor is one that is part of a decimal. A 13-digit epoch-millisecond timestamp starts with no card brand's prefix and stays. Passport numbers and plain bank account numbers are not types: they have no checksum or distinctive shape, and a pattern for them would also catch hashes, ticket ids, hostnames and serial numbers.

## What stays readable

Usernames, email addresses, IP addresses and hostnames, which investigations need, and everything else the masking above keeps.

## Things to know

- Only new model input and new tool results are masked. Findings, chats, documents and stored run records written before the setting was switched on are not rewritten, and switching it off does not unmask what was stored masked.
- Each agent run (and each chat turn) reads the setting as it starts and keeps it until it ends or parks; a resumed run reads it again. Python model calls read it at most 10 seconds late. Nothing needs a restart.
- A masked value counts in a tool call's existing `redacted` count, with sign-in values. An agent's frame carries `personal_data: true` when the setting was on, so a replay rebuilds what was sent.
- Masking twice changes nothing: a placeholder is never masked again.
