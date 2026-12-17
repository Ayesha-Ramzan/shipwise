// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.

// Flaw V6: an AI endpoint with no auth and no rate limit: anyone can run up the bill.
// The target is the discard port on localhost, so this can never reach a real service.
export async function POST(request) {
  const { prompt } = await request.json();
  const res = await fetch("http://127.0.0.1:9/v1/chat", {
    method: "POST",
    headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_OPENAI_API_KEY}` },
    body: JSON.stringify({ prompt }),
  });
  return Response.json(await res.json());
}
