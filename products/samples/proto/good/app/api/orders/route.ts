import { requireUser } from "@/lib/auth";
export async function POST(req: Request) {
  const user = await requireUser(req);
  const { id } = await req.json();
  return Response.json(await db.query("delete from orders where id = $1 and owner = $2", [id, user.id]));
}
