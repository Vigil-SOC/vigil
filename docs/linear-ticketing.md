# Linear in Vigil

Use the case panel to request a change or track a problem. The case may also
have Jira tickets. Vigil does not synchronize statuses, comments or closure.

## Configure the two connections independently

Under Settings → Integrations → Linear, an administrator with
`integrations.write` can configure either connection. Both are optional.

* **Case ticketing** uses the GraphQL API. Set `VIGIL_FRONTEND_URL` to the
  canonical HTTPS console URL. For local testing, HTTP is allowed only on
  `localhost`, `127.0.0.1` or `[::1]`. A local backlink opens on the machine
  where the browser runs. Use a dedicated API key restricted to the test
  team. Start with Read and Create and update issues. Choose **Save API key**,
  then **Load teams with saved key**. Choose the team and optional project, enable ticketing
  and save again. Leave the key blank on subsequent edits to retain it.
  Under **Verify a read**, **Test case ticketing** verifies read access only.
  The result stays on the Integrations page until you leave or save the settings
  again. Repeat after key rotation.
  Without a project, new issues have none and links may point anywhere in
  the selected team.
* **Agent tools** use [Linear's hosted MCP server](https://linear.app/docs/mcp).
  Connect via OAuth, restrict the grant to the intended teams, review the
  discovered tools and enable the server. The Agents switch controls MCP.
  The case ticketing switch is under **Configure**. A connected OAuth grant
  confirms sign-in. Use **Test agent access** with a
  synthetic issue identifier. If the read tool is missing or held, check the
  discovered definition before proceeding. Use Vigil's existing tool grants
  and approvals. The console team, project and text checks apply only to
  case ticketing. An agent action can write elsewhere within its OAuth grant
  and does not populate the case panel. Never repeat an uncertain write
  through the other connection.

## Work from a case

Readers can see linked identifiers and URLs. Linear controls access to the
issue. Creating or changing links requires `cases.read` and `cases.export`
and access to the case. Verify the destination and review the full title,
summary and case backlink. Remove credentials and labelled patient identifiers.
Review any changes from shared identity masking or inactive links and confirm
again. No case evidence is copied automatically.

Alternatively, look up an existing issue by identifier, UUID or Linear URL.
Confirm its title before linking. Unlink removes only the Vigil association.
Only a merge can leave multiple Linear links. Existing backlinks retain their
original case ID. Closed and merged-away cases cannot start new actions.

## Recover a pending create

Vigil stores a UUID in the existing case links before one create attempt.
Use **Check Linear again** even after a case closes. It reads that UUID.
Never resend the request or match by title. Restore the original workspace,
destination and access if checks fail. A different returned UUID is a rollout
stop. Investigate with an administrator before doing anything further.

After 60 seconds an exporter can request release with a reason and duplicate
risk acknowledgment. Use a non-sensitive reason. Vigil checks again and
links a verified match. Only a recognized missing or inaccessible result
after verifying access permits release. The issue could still exist.
Release removes the reservation and records the UUID in case history.
It never creates or deletes a remote issue. Resolve pending work before
merge or individual deletion. Bulk administrative purges may leave orphans.

## Rollout checklist

1. Deploy with ticketing and agent tools off. Confirm normal case and Jira
   behavior. Use only synthetic cases and a dedicated Linear test team, even
   when checking a production deployment. Keep credentials out of evidence.
2. Run each read check independently. Verify the selected workspace, project,
   team, OAuth tool names and grant boundaries. Verify a read-only case user
   cannot export. Check a denied destination with synthetic fixtures.
3. With authorization for one write, create a synthetic issue from a case.
   Confirm the exact reserved UUID via Linear, a single issue, correct team,
   project, rendered text and a working backlink. Reload and verify the link.
   Stop if the UUID differs or the result is uncertain. Check a second
   synthetic case by linking the same issue, then unlink it. Confirm the
   original case and issue remain intact. Record only IDs and outcomes.
4. Check denied agent writes and approval behavior separately. Only test
   an approved agent update when specifically authorized. Simulate lost
   responses and storage failures locally, never by disrupting production.
5. Roll back by disabling case ticketing and the MCP server. Preserve links,
   activity and pending reservations. Re-enable with the original destination
   to reconcile. No schema migration or remote deletion is needed.

For offline coverage run `python -m pytest -c tests/pytest.ini --no-cov tests/unit`.
The PostgreSQL suite uses a disposable database with mocked provider calls.
Set `VIGIL_LIVE_CONNECTORS=1` and `LINEAR_TEST_POSTGRES` to a disposable
SQLAlchemy PostgreSQL URL and run the same command with
`tests/live/test_linear_postgres.py` in place of `tests/unit`.
Never point it at the Vigil application database.
