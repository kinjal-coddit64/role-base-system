-- Built-in roles and permissions. Safe to re-run: every statement is idempotent.

INSERT INTO permissions (name, description) VALUES
  ('users:read',        'View user accounts'),
  ('users:update',      'Activate or deactivate user accounts'),
  ('users:assign_role', 'Change the role assigned to a user'),
  ('users:delete',      'Delete user accounts'),
  ('roles:read',        'View roles, permissions and their assignments'),
  ('roles:manage',      'Create roles and change which permissions they grant')
ON CONFLICT (name) DO NOTHING;

INSERT INTO roles (name, description) VALUES
  ('admin',   'Full access to the system'),
  ('manager', 'Can view users, roles and permissions'),
  ('user',    'Standard authenticated user')
ON CONFLICT (name) DO NOTHING;

-- admin: every permission
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.name = 'admin'
ON CONFLICT DO NOTHING;

-- manager: read-only access
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.name IN ('users:read', 'roles:read')
WHERE r.name = 'manager'
ON CONFLICT DO NOTHING;
