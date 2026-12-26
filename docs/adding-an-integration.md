# Adding an integration

An integration is one folder, `core/integrations/<name>/`. Nothing outside it
lists the folder: the backend finds its descriptor and the daemon finds its
adapter by scanning `core/integrations/*/`. Folders whose name starts with `_`
(`_base`) are skipped.

## The folder

```
core/integrations/acme/
  __init__.py
  descriptor.py   # required: what the integration is, and its tool servers
  adapter.py      # optional: how the daemon pulls its alerts
```

### `descriptor.py`

Calls `register_descriptor` once at import:

```python
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ACME = register_descriptor(
    IntegrationDescriptor(
        id="acme",
        category="EDR",
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
        ),
    )
)
```

`fields` is the complete list of settings: the config resolver returns only
what the descriptor declares. A `secret=True` field is kept in the secret
store, under `<ID>_<FIELD>` (`ACME_TOKEN`), never in plaintext config.

A descriptor that fails to import raises on purpose rather than being skipped:
a vendor left silently unregistered would have its secret fields saved in
plaintext.

The Settings card and form come from the descriptor too: see
[Its card and form](#its-card-and-form).

### `adapter.py` (optional)

Present only when the daemon should poll the integration for alerts. It calls
`register_adapter` once at import with a factory. The factory, called with
nothing, builds the integration's own adapter; called with an instance id, it
builds that instance's.

```python
from typing import Any, Dict, Optional

from core.config import is_integration_enabled
from core.federation.contract import FederationAdapter, FetchResult, register_adapter


class AcmeAdapter:
    name = "acme"            # registry key and federation source id
    integration_id = "acme"  # the descriptor id this adapter polls

    def __init__(self, instance: Optional[str] = None) -> None:
        if instance:
            self.name = self.integration_id = instance

    def is_configured(self) -> bool:
        return is_integration_enabled(self.integration_id)

    def default_interval(self) -> int:
        return 300

    async def fetch(self, *, cursor: Dict[str, Any], max_items: int) -> FetchResult:
        ...  # an empty cursor means "from now": never backfill


def _factory(instance: Optional[str] = None) -> FederationAdapter:
    return AcmeAdapter(instance)


register_adapter(AcmeAdapter.name, _factory)
```

Set `integration_id` to the descriptor id whenever the registry key differs
from it (`elastic` polls `elastic-siem`): instances and Test find the adapter
through it.

An adapter that fails to import is logged with its traceback and skipped; the
other adapters still poll.

Once the integration is enabled, the daemon seeds its federation source and
polls it. No other file needs an edit.

### Test

An integration with an adapter and no bespoke check gets a default Test: one
`fetch` from an empty cursor with `max_items=1`, storing nothing. A 401 or 403
reads as a rejected credential; any other HTTP error, or no answer, as
unreachable. An adapter that reports `is_configured()` false is not checked.
For a stricter Test, add a check to `_CHECKS` in
`core/integrations/credential_check.py`; a bespoke check always wins.

### What the folder may import

Keep the folder to the integration contract:

- `core.federation.contract`: `FetchResult`, `FederationAdapter`,
  `register_adapter`
- `core.integrations._base.descriptor`: `IntegrationDescriptor`,
  `IntegrationField`, `register_descriptor`
- `core.integrations.http_feed.adapter.feed_finding`, to turn a record shaped
  like the [HTTP feed contract](http-feed.md) into a finding

## Its card and form

The descriptor carries what Settings → Integrations shows. The backend serves
it at `GET /api/config/integration-definitions` (definitions only, never a
saved value), and the console renders the card and form from it. The console
keeps no list of integrations to edit: a descriptor with no `name` has no card.
`core/integrations/http_feed/descriptor.py` is a complete example.

On `IntegrationDescriptor`:

| Attribute | Shown as |
| --- | --- |
| `name` | the card's title; required to be served |
| `description` | the setup drawer's text, and the card's unless `summary` is set; rendered as text |
| `summary` | the card's text, when it is shorter than the drawer's |
| `category` | the card's group: one of the labels of `MCP_CATEGORIES` in `clients/web/src/screens/settings/integrationsData.ts` (`SIEM / Data Lake`, `Cloud Security`, …). An integration that launches a server is also graded by it (`_CATEGORY_TIERS` in `core/memory/source_tier.py`) |
| `docs_url` | the drawer's docs link |
| `logo` | an SVG file name beside `descriptor.py`, served by the backend; without one the card shows its category's icon |
| `data_source`, `badge` | the chip on findings whose `data_source` is this value: `SourceBadge(label, color, icon)`. Setup offers alert collection for it only when the folder has an `adapter.py`; a webhook source (Cloudflare) names its `data_source` without one |
| `instances` | the drawer offers "Add another" |
| `proxy_note` | appended to the proxy type's help, when the shared proxy covers only part of the integration |

On each `IntegrationField` (a field with no `label` is not shown):

| Attribute | Shown as |
| --- | --- |
| `label`, `help`, `placeholder` | the field's label, hint and placeholder |
| `required` | the form will not save without it |
| `default` | the value when nothing is saved; also what the config resolver returns, so set it only to what every reader already falls back to |
| `form_default` | the form's starting value only, when the resolver must still return nothing for an unset field (a templated URL Test should name as missing). `BLANK` instead keeps `default` out of the form, which shows the field blank while the resolver still returns it (Google SecOps' `region`) |
| `kind` | only `"url"` or `"select"`; every other type is derived: `secret=True` is a password, `value_type="bool"` a switch, `"int"` a number, else text |
| `options` | a select's `(value, label)` pairs |
| `section` | groups the field under a collapsible heading |
| `multiline` | a secret holding a pasted document: a masked textarea |
| `json` | the value must parse as a JSON object |
| `show_when` | `(field, values)`: shown only while that field holds one of them |
| `default_if_saved` | `(fields, value)`: the default for a card saved before this field existed |
| `server_checked` | the save refuses some values: the form asks the draft check before saving and shows the refusal in the field |

Whether the integration launches no server (it names no `mcp_server_names`)
and whether it takes the shared proxy fields (`PROXY_SUPPORTED` in
`core/integrations/integration_secrets.py`) are served from the backend's own
rules; the descriptor does not repeat them.

## Refusing a value before it is saved

A rule the save applies to an integration's values goes in
`integration_refusal` in `services/api/routers/config.py`. The save and
`POST /api/config/integrations/<id>/check` (the draft check) both call it, so
the console never holds a copy of the rule. Mark each field the rule reads
`server_checked=True`. Return a `Refusal` that names the field, so the form
shows it there; one that names none shows above the form. The draft check is
gated at `integrations.write`, like the save: a rule may resolve addresses.

A card that signs in to AWS takes its Authentication select and each mode's
fields, with their text and `server_checked`, from `aws.auth_fields` in
`core/integrations/_base/aws.py` (OpenSearch uses it).

## Shipping it

Both images copy `core/` whole (`infra/docker/Dockerfile.backend` and
`infra/docker/Dockerfile.daemon`), so a new folder ships on the next build of
both.

The scan reads the image's own `core/integrations` and nothing else. There is
no setting, environment variable or path for loading an integration from
outside the image: an out-of-tree integration means copying its folder into
`core/integrations/` and rebuilding.

## A tool server

A tool server for agents is defined on the descriptor, as `mcp_servers`: each
server name maps to its entry, written unsubstituted in the standard MCP
server-entry shape (`command`/`args`/`cwd`/`env` for a launch,
`url`/`headers`/`oauth` for a remote server). `mcp_server_names` is derived
from its keys. `catalog_entries` in `core/integrations/_base/descriptor.py`
builds the catalogue from every descriptor's `mcp_servers`; a name two
descriptors both define stops the backend at startup.

A descriptor may exist only to own a tool server: `github`, `firecrawl`,
`gcp_threat_intel` and `security_detections` hold nothing but their server,
their fields and their card. Security Detections has no fields, so its card is
only switched on.

A remote entry's `url` and `headers` may hold `${<ID>_<FIELD>}` placeholders,
filled at each connect by `remote_target` in
`core/integrations/mcp/service.py`. A placeholder naming a field of the
owning integration reads that field's saved value, secret or not
(`owned_values`); any other name reads the secret store, then the environment.
So Splunk's official server (`splunk-mcp` in
`core/integrations/splunk/descriptor.py`) keeps its `url` an ordinary field,
and `${SPLUNK_MCP_URL}` is filled from what its card saved.

```python
ACME = register_descriptor(
    IntegrationDescriptor(
        id="acme",
        category="EDR",
        mcp_servers={
            "acme": {
                "url": "${ACME_URL}",
                "headers": {"Authorization": "Bearer ${ACME_TOKEN}"},
            },
        },
        fields=(
            IntegrationField("url", secret=True),
            IntegrationField("token", secret=True),
        ),
    )
)
```

A tool server can also be **a declared source**: `sources/<name>.md` in the
declared directory, with a literal https `url` and `{{field}}` credentials (see
`core/sources.py`). It needs no code and no rebuild. For the Trino and Cribl
Search servers a federated search engine sits behind, see
[federated search](federated-search.md).

So an integration's tool server is defined on its descriptor, and an
operator's own server is a declared source.
