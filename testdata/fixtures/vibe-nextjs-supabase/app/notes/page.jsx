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
    // Cross-layer flaw: no route serves this path. (Not /api/notes/export: app/api/notes/[id] would
    // match it, since a dynamic segment takes any value.)
    await fetch("/api/reports/export");
  }
  return (
    <form onSubmit={save}>
      <textarea value={body} onChange={(e) => setBody(e.target.value)} />
      <button type="submit">Save</button>
    </form>
  );
}
