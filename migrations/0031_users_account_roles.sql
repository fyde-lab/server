-- Every user now has one of three roles, telling its place in its account
-- as well as its privilege level:
-- - "admin": a server admin, holding its own account;
-- - "account_holder": holds its account (created it, or got it when it was
--   moved out of another one): deleting it deletes the account;
-- - "account_user": belongs to an account another user holds.
-- Until now every user registered its own account, which names it as its
-- `principal_user_id`: each "user" holds its account.
UPDATE users SET role = 'account_holder' WHERE role = 'user';

ALTER TABLE users ALTER COLUMN role SET DEFAULT 'account_holder';

ALTER TABLE users
    ADD CONSTRAINT users_role_known CHECK (role IN ('admin', 'account_holder', 'account_user'));

-- An account now goes with its holder, so none is left without users. Only
-- deleting a user before this migration could leave one: it holds nothing
-- (the user's size was released as it was deleted).
DELETE FROM accounts a WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.account_id = a.id);

-- `principal_user_id` always names the account's holder, one of its users.
-- Every account has a single user so far, which is it.
UPDATE accounts a
SET principal_user_id = (
    SELECT u.id FROM users u WHERE u.account_id = a.id ORDER BY u.created_at, u.id LIMIT 1
)
WHERE NOT EXISTS (
    SELECT 1 FROM users p WHERE p.id = a.principal_user_id AND p.account_id = a.id
);
