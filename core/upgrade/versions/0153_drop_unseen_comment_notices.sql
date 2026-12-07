-- Comments used to store these two kinds with the case set, which the bell
-- never lists, so nobody has seen them (#5842). Comments now notify through
-- the bell, whose rows carry no case, so this cannot remove a live notice.
DELETE FROM public.case_notifications
WHERE notification_type IN ('comment_mention', 'new_comment')
  AND case_id IS NOT NULL;
