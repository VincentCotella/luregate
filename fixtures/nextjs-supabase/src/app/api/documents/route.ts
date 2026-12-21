// Static discovery fixture only. No application or data source is connected.
export async function GET() {
  return Response.json({ documents: [] });
}
