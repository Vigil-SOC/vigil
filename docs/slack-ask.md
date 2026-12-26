# Asking Vigil in a case's Slack thread

Each case's Slack notices go to one thread in the Slack integration's
`default_channel` (#6224). A person can ask Vigil about the case in that thread
by mentioning the bot (#7103):

> @Vigil what did you find?

## Who can ask

Only a Slack user an admin has linked to an active Vigil account (Users → Edit
User → **Slack user ID**, #7102). The question runs as that person: their
`ai_chat.use` and `cases.read`, their case access, and pseudonyms for someone
without `entities.clear`. Anyone else who mentions the bot gets one reply saying
their Slack account isn't linked and a Vigil admin can link it. Linking a person
is the only switch; clearing their Slack user ID stops it.

## What happens

- The daemon reads case threads every 2 minutes, so the first reply, "Working on
  your question…", can take up to 2 minutes, plus the model's time for the
  answer. That message is then edited into the answer, with the case link.
- The answer is an Ask Vigil turn with no agent selected (the **Chat** model
  assignment), the case attached and its brief rebuilt for this turn. The turn
  only gets tools that read: it never changes the case and never asks for an
  approval.
- Earlier questions to the bot in the same thread, and its answers, are the
  conversation's history (the most recent few). Nothing else is stored; the
  question itself becomes a case comment like any other reply.
- Just before it posts, Vigil checks again that the link, the account, its
  permissions and the case (open, readable, not restricted) still hold. If not,
  or if the model fails, the reply is a fixed line with no case detail.
- Only threads of open, unrestricted cases are read. A mention anywhere else is
  never read.

## Audience

Everyone in `default_channel` reads every answer. Use a private channel whose
members may see the cases Vigil posts about. While **Hide identities in shared
channels** is on (Settings → System → Hidden identities; on for a new install, off
after an upgrade until an admin switches it on), every answer shows pseudonyms in
place of real users, hosts, email addresses and internal IP addresses, whoever
asked; an answer that can't be checked is not posted.

## Slack app scopes

`chat:write`, `channels:history` (public channels) or `groups:history` (private
channels), `users:read` and `users:read.email`.
