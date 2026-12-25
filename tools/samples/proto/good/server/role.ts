// The role comes from the session on the server. The browser cannot choose it.
export const canDelete = async (session: { user: { id: string } }) => {
  const role = (await db.query("select role from members where user_id = $1", [session.user.id])).rows[0].role;
  return role === "admin";
};
