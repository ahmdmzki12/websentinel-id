-- Promote existing reviewer/viewer accounts to unified admin operator role
UPDATE users SET role = 'admin' WHERE role IN ('reviewer', 'viewer');
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'admin';
