-- cases.close and cases.restrict are split from cases.write: every role holding
-- cases.write held both powers before, so it gets both. Literals, so a later
-- catalog edit does not change this. A key a role already names is left as it is.

UPDATE public.roles
SET permissions = COALESCE(permissions, '{}'::jsonb) || '{"cases.close": true}'::jsonb,
    updated_at = NOW()
WHERE permissions->>'cases.write' = 'true'
  AND NOT (permissions ? 'cases.close');

UPDATE public.roles
SET permissions = COALESCE(permissions, '{}'::jsonb) || '{"cases.restrict": true}'::jsonb,
    updated_at = NOW()
WHERE permissions->>'cases.write' = 'true'
  AND NOT (permissions ? 'cases.restrict');
