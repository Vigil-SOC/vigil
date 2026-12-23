-- Why the provider cut an assistant answer off (#6815): output_truncated or
-- content_filtered, from the stop causes in services/agent/contracts/facts.json.
-- Null on every answer the model finished. complete stays true: the text stands.
ALTER TABLE public.chat_messages
    ADD COLUMN IF NOT EXISTS stop_cause character varying(80);
