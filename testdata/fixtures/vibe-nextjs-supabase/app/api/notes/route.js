// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
import { supabase } from "../../../lib/supabase";

// Flaw V7: the form validates with zod in the browser (app/notes/page.jsx), but this route takes
// the body as is: any owner_id, any size, any type.
export async function POST(request) {
  const body = await request.json();
  const { data, error } = await supabase.from("notes").insert(body).select();
  if (error) {
    // Flaw V5: internal error details go straight to the client.
    return Response.json({ error: error.message, stack: new Error().stack }, { status: 500 });
  }
  return Response.json(data);
}
