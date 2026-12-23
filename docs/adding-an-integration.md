# Adding an integration

An integration lives in one folder, `core/integrations/<name>/`. Both the
backend and the daemon images copy `core/` (`infra/docker/Dockerfile.backend`,
`Dockerfile.daemon`), so a folder there reaches both.

## What the folder holds

- `descriptor.py` calls `register_descriptor(IntegrationDescriptor(...))`. It is
  found by a scan of `core/integrations/*/descriptor.py`; nothing lists it. An
  import error in it fails loudly on purpose: a descriptor that does not
  register leaves its secret fields saved in plaintext.
- `adapter.py`, when Vigil polls the integration for findings, calls
  `register_adapter` from `core.federation.contract`.

What an integration folder builds on, so a change to these is made knowingly:
`core.federation.contract`, `IntegrationDescriptor`, `IntegrationField`,
`SourceBadge`, `register_descriptor` (`core/integrations/_base/descriptor.py`)
and `feed_finding` (`core/integrations/http_feed/adapter.py`).

## Its card and form

The descriptor carries what Settings → Integrations shows. The backend serves
it at `GET /api/config/integration-definitions` (definitions only, never a
saved value), and the console renders the card and form from it. A served
definition replaces a static entry of the same id in
`clients/web/src/config/integrations.ts`; a descriptor with no `name` is not
served. `core/integrations/http_feed/descriptor.py` is a complete example.

On `IntegrationDescriptor`:

| Attribute | Shown as |
| --- | --- |
| `name` | the card's title; required to be served |
| `description` | the card's text, rendered as text |
| `category` | the card's group: one of the labels of `MCP_CATEGORIES` in `clients/web/src/screens/settings/integrationsData.ts` (`SIEM / Data Lake`, `Cloud Security`, …). An integration that launches a server is also graded by it (`_CATEGORY_TIERS` in `core/memory/source_tier.py`) |
| `docs_url` | the drawer's docs link |
| `logo` | an SVG file name beside `descriptor.py`, served by the backend; without one the card shows its category's icon |
| `data_source`, `badge` | the chip on findings whose `data_source` is this value: `SourceBadge(label, color, icon)` |
| `instances` | the drawer offers "Add another" |

On each `IntegrationField` (a field with no `label` is not shown):

| Attribute | Shown as |
| --- | --- |
| `label`, `help`, `placeholder` | the field's label, hint and placeholder |
| `required` | the form will not save without it |
| `default` | the value when nothing is saved; also what the config resolver returns |
| `kind` | only `"url"` or `"select"`; every other type is derived: `secret=True` is a password, `value_type="bool"` a switch, `"int"` a number, else text |
| `options` | a select's `(value, label)` pairs |
| `section` | groups the field under a collapsible heading |
| `multiline` | a secret holding a pasted document: a masked textarea |
| `json` | the value must parse as a JSON object |
| `show_when` | `(field, values)`: shown only while that field holds one of them |
| `default_if_saved` | `(fields, value)`: the default for a card saved before this field existed |
| `server_checked` | the save refuses some values: the form asks the draft check before saving and shows the refusal in the field |

Whether the integration launches no server (`serverless()` in
`core/integrations/integration_bridge_service.py`) and whether it takes the
shared proxy fields (`PROXY_SUPPORTED` in
`core/integrations/integration_secrets.py`) are served from the backend's own
rules; the descriptor does not repeat them.

## Refusing a value before it is saved

A rule the save applies to an integration's values goes in
`integration_refusal` in `services/api/routers/config.py`. The save and
`POST /api/config/integrations/<id>/check` (the draft check) both call it, so
the console never holds a copy of the rule. Mark each field the rule reads
`server_checked=True`.
