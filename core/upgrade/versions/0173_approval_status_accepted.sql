-- A person's recorded acceptance of a step Vigil cannot carry out, and a step left
-- unanswered at a close (#6481). `accepted` means nothing ran and nothing will;
-- `not_taken` is written by the close paths. Neither is a column: they are two more
-- values of the one status, so the constraint that listed five lists seven.
ALTER TABLE public.approval_actions DROP CONSTRAINT approval_actions_status_check;
ALTER TABLE public.approval_actions ADD CONSTRAINT approval_actions_status_check
    CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed',
                      'accepted', 'not_taken'));
