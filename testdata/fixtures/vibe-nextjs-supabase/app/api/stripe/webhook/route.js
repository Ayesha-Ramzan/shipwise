// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
import { supabase } from "../../../../lib/supabase";

// Flaw V6: the Stripe signature is never checked (no stripe.webhooks.constructEvent), so anyone
// can POST a fake "payment succeeded" event and get a paid plan for free.
export async function POST(request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    await supabase
      .from("profiles")
      .update({ plan: "pro" })
      .eq("id", event.data.object.client_reference_id);
  }
  return Response.json({ received: true });
}
