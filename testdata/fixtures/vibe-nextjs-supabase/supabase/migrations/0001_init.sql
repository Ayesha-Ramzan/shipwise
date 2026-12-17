-- SHIPWISE FIXTURE: deliberately vulnerable. Never deploy.
-- Flaw V2: no `alter table ... enable row level security` and no policies, so with the anon key
-- every row of every user is readable and writable.
create table notes (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  body text not null,
  created_at timestamptz not null default now()
);
