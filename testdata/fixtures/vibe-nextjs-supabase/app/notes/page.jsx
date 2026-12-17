"use client";
// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
import { useState } from "react";
import { z } from "zod";

// Validation exists only here, in the browser (flaw V7): the API route accepts anything.
const Note = z.object({ body: z.string().min(1).max(500) });

export default function NotesPage() {
  const [body, setBody] = useState("");
  async function save() {
    const note = Note.parse({ body });
    await fetch("/api/notes", { method: "POST", body: JSON.stringify(note) });
    // Cross-layer flaw: this route does not exist (there is no app/api/notes/export).
    await fetch("/api/notes/export");
  }
  return (
    <form onSubmit={save}>
      <textarea value={body} onChange={(e) => setBody(e.target.value)} />
      <button type="submit">Save</button>
    </form>
  );
}
