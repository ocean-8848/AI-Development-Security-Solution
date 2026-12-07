create table public.orders (id bigint primary key, owner uuid references auth.users, amount numeric);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select using (auth.uid() = owner);
