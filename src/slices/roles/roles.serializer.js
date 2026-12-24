export function toRoleResponse(row) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    permissions: row.permissions ?? [],
    userCount: Number(row.user_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function toPermissionResponse(row) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
  };
}
