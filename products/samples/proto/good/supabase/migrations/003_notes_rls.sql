alter table public.notes enable row level security;
create policy "own notes" on public.notes for all using (auth.uid() = owner) with check (auth.uid() = owner);
-- using (true) is for the service role only, which runs on the server
create policy "nightly export" on public.notes for select to service_role using (true);
insert into storage.buckets (id, name, public) values ('invoices', 'invoices', false);
create function public.note_count() returns bigint language sql security definer set search_path = '' as 'select count(*) from public.notes';
