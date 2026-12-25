-- Row level security comes in the next migration: a check that reads one file at a time would report this table
create table public.notes (id bigint primary key, owner uuid references auth.users, body text);
