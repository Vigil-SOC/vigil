-- entities.clear shows real entity values. Every role held them before the
-- permission existed, so every role gets it: built-in, custom, and the roles
-- service accounts hold. A literal, so a later catalog edit does not change it.
-- A role that already names the key (true or false) is left as it is.

UPDATE public.roles
SET permissions = COALESCE(permissions, '{}'::jsonb) || '{"entities.clear": true}'::jsonb,
    updated_at = NOW()
WHERE NOT (COALESCE(permissions, '{}'::jsonb) ? 'entities.clear');
