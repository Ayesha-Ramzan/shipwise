// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
import { supabase } from "../../../../lib/supabase";

// Flaw V3 (IDOR): the note is read and deleted by the id from the URL. Nobody checks that it
// belongs to the signed-in user, so any user can read or delete anyone's notes.
export async function GET(_request, { params }) {
  const { data } = await supabase.from("notes").select("*").eq("id", params.id).single();
  return Response.json(data);
}

export async function DELETE(_request, { params }) {
  await supabase.from("notes").delete().eq("id", params.id);
  return Response.json({ ok: true });
}
