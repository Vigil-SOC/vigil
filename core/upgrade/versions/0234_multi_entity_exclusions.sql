-- Extract every finding Entity Key into an indexed text[] column so analyst
-- exclusions can match conjunctions of entity keys (#7772, epic #7771).
-- Keep in sync with FINDING_IP_KEYS (core/storage/ip_address.py),
-- CONTEXT_LISTS / CONTEXT_SCALARS (core/storage/entity_context.py),
-- core/storage/defang.py, and core/memory/entity_keys.py.
CREATE OR REPLACE FUNCTION public.finding_entity_keys(entity_context jsonb) RETURNS text[]
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, public, pg_temp
AS $$
  WITH raw_items AS (
    SELECT 'ip'::text AS kind, v AS raw_val
    FROM unnest(public.finding_ips(entity_context)) AS v
    WHERE jsonb_typeof(entity_context) = 'object'
    UNION ALL
    SELECT m.kind, v.val
    FROM (VALUES
      ('host', 'hostnames'),
      ('host', 'hostname'),
      ('user', 'usernames'),
      ('user', 'users'),
      ('user', 'user'),
      ('hash', 'file_hashes'),
      ('domain', 'domains'),
      ('process', 'processes'),
      ('url', 'urls'),
      ('email', 'emails'),
      ('agent', 'agents'),
      ('arn', 'arns'),
      ('gcp_resource', 'gcp_resources'),
      ('azure_resource', 'azure_resources'),
      ('workload', 'workloads')
    ) AS m(kind, field)
    CROSS JOIN LATERAL (
      SELECT entity_context ->> m.field AS val
      WHERE jsonb_typeof(entity_context) = 'object'
        AND jsonb_typeof(entity_context -> m.field) = 'string'
      UNION ALL
      SELECT e #>> '{}' AS val
      FROM jsonb_array_elements(
        CASE WHEN jsonb_typeof(entity_context) = 'object'
          AND jsonb_typeof(entity_context -> m.field) = 'array'
          THEN entity_context -> m.field END
      ) AS e
      WHERE jsonb_typeof(e) = 'string'
    ) AS v
  ),
  trimmed AS (
    SELECT
      kind,
      btrim(
        raw_val,
        U&'\0009\000A\000B\000C\000D\001C\001D\001E\001F\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000\FEFF'
      ) AS val
    FROM raw_items
    WHERE raw_val IS NOT NULL
  ),
  defanged AS (
    SELECT
      kind,
      regexp_replace(
        replace(
          regexp_replace(
            regexp_replace(val, '\[\.\]|\(\.\)|\{\.\}', '.', 'g'),
            '(^|[^A-Za-z0-9_])hxxp',
            '\1http',
            'gi'
          ),
          '[:]',
          ':'
        ),
        '\[at\]',
        '@',
        'gi'
      ) AS val
    FROM trimmed
    WHERE val <> ''
  ),
  folded AS (
    SELECT
      kind,
      CASE
        WHEN kind IN ('arn', 'gcp_resource', 'workload') THEN val
        WHEN kind = 'process' AND left(val, 1) = '/' THEN val
        WHEN kind = 'azure_resource' THEN rtrim(lower(val), '/')
        WHEN kind = 'url' THEN (
          SELECT lower(p.prefix || p.head) || substr(p.rest, length(p.head) + 1)
          FROM (
            SELECT
              CASE WHEN s.sep > 0 THEN substr(val, 1, s.sep + 2) ELSE '' END AS prefix,
              CASE WHEN s.sep > 0 THEN substr(val, s.sep + 3) ELSE val END AS rest
            FROM (SELECT strpos(val, '://') AS sep) AS s
          ) AS split_scheme
          CROSS JOIN LATERAL (
            SELECT
              split_scheme.prefix,
              split_scheme.rest,
              coalesce(substring(split_scheme.rest FROM '^[^/?#]*'), '') AS head
          ) AS p
        )
        ELSE lower(val)
      END AS val
    FROM defanged
  )
  SELECT coalesce(
    array_agg(DISTINCT (kind || ':' || val) ORDER BY (kind || ':' || val)),
    '{}'
  )
  FROM folded
  WHERE val <> '';
$$;

-- create_all runs everything above this line (core/storage/models/finding.py).

ALTER TABLE public.findings
  ADD COLUMN entity_keys text[] GENERATED ALWAYS AS (public.finding_entity_keys(entity_context)) STORED;

CREATE INDEX idx_finding_entity_keys ON public.findings USING gin (entity_keys);

ALTER TABLE public.ip_exclusions ADD COLUMN entity_keys text[];
UPDATE public.ip_exclusions SET entity_keys = ARRAY['ip:' || ip] WHERE entity_keys IS NULL;
ALTER TABLE public.ip_exclusions ALTER COLUMN entity_keys SET NOT NULL;
ALTER TABLE public.ip_exclusions ALTER COLUMN ip DROP NOT NULL;
ALTER TABLE public.ip_exclusions ADD COLUMN expires_at timestamp without time zone;
ALTER TABLE public.ip_exclusions
  ADD CONSTRAINT ck_ip_exclusions_entity_keys CHECK (cardinality(entity_keys) >= 1);
DROP INDEX IF EXISTS public.uniq_ip_exclusions_active_ip;
CREATE INDEX idx_ip_exclusions_active ON public.ip_exclusions (expires_at) WHERE removed_at IS NULL;
