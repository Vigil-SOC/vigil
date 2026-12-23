-- The LogLM connector is retired: nothing reads its URL, and nothing checks
-- loglm.view. The loglm row and its enabled stay: that switch is LogLM's finding
-- intake (#6089), and an operator's Off must survive.
UPDATE public.integration_configs
SET config = config - 'connectorUrl'
WHERE integration_id = 'loglm' AND config ? 'connectorUrl';

UPDATE public.roles
SET permissions = permissions - 'loglm.view'
WHERE permissions ? 'loglm.view';
