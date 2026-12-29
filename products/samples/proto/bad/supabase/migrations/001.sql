-- 教学样本
create table public.orders (id bigint primary key, customer text, amount numeric);
create table public.profiles (id uuid primary key, phone text);
alter table public.profiles enable row level security;
create policy "anyone" on public.profiles for all using (true) with check (true);
insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);
