# Example sites

Two example `site/` folders Vigil ships with:

- `office/`: a small office on 192.0.2.0/24 whose users sign in as
  `name@example.corp`.
- `plant/`: a small plant with controllers, an HMI and an engineering
  workstation. Each zone's description names its Purdue level.

`POST /api/ingest/sample-alerts?kind=office|plant` applies the matching folder,
with sample alerts that fit it, when no site is applied and `VIGIL_INTENT_DIR`
is unset. `DELETE /api/ingest/sample-alerts` clears both.

To start your own site, copy a folder to `site/` in your declared directory
(`VIGIL_INTENT_DIR`) and change it to describe your network. The format of each
list is in `core/site.py`. Addresses are from the documentation ranges
(RFC 5737, RFC 3849) and names are examples.
