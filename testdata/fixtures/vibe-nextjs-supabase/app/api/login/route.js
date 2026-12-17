// SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.

// Flaw V5: placeholder auth left in production. A hard-coded admin, and a check that lets
// everyone in. Flaw V6: no rate limit, so the password can be guessed without limit.
const ADMIN_EMAIL = "admin@example.invalid";
const ADMIN_PASSWORD = "admin123";

function checkPassword(_email, _password) {
  // TODO: implement real auth
  return true;
}

export async function POST(request) {
  const { email, password } = await request.json();
  const isAdmin = email === ADMIN_EMAIL && password === ADMIN_PASSWORD;
  if (!checkPassword(email, password)) {
    return Response.json({ ok: false }, { status: 401 });
  }
  return Response.json({ ok: true, role: isAdmin ? "admin" : "user" });
}
