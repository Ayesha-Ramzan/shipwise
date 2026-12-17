// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
import { createClient } from "@supabase/supabase-js";

// Flaw V2: the service_role key bypasses every row-level security policy, and a NEXT_PUBLIC_
// variable is bundled into the browser JavaScript, so any visitor gets full database access.
export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY,
);
