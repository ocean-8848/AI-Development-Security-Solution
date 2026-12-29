export async function POST(req: Request) {
  const { id } = await req.json();
  return Response.json(await db.query(`delete from orders where id = ${id}`));
}
