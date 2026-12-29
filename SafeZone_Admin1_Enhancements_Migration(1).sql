-- SafeZone Admin 1 enhancements: notification read state, operational audit visibility,
-- wallet transaction history access, and duplicate deposit transaction protection.
-- Additive migration. Run only AFTER the existing SafeZone baseline and
-- MASTER_AUDIT_PRICE_LOCK_MIGRATION.sql have been installed and backed up.
-- This script does not modify existing order/deposit/wallet records.

begin;

-- 1) Admin 1 may read wallet ledger rows; no direct write permission is granted.
alter table public.wallet_transactions enable row level security;
drop policy if exists wallet_transactions_admin1_read on public.wallet_transactions;
create policy wallet_transactions_admin1_read
  on public.wallet_transactions
  for select to authenticated
  using (public.is_admin1());
grant select on public.wallet_transactions to authenticated;

-- 2) Admin 1 may read only operational audit events relevant to their role.
-- Super Admin retains the existing all-audit read policy.
drop policy if exists admin_activity_logs_admin1_read on public.admin_activity_logs;
create policy admin_activity_logs_admin1_read
  on public.admin_activity_logs
  for select to authenticated
  using (
    public.current_user_role() = 'admin1'
    and entity in ('orders','deposits','wallets','wallet_transactions')
  );
grant select on public.admin_activity_logs to authenticated;

-- 3) Durable per-admin read/unread state for pending order/deposit notifications.
create table if not exists public.admin1_notification_reads (
  admin_id uuid not null references public.profiles(id) on delete cascade,
  notification_key text not null,
  read_at timestamptz not null default now(),
  primary key (admin_id, notification_key),
  constraint admin1_notification_reads_key_check
    check (notification_key ~ '^(order|deposit):[A-Za-z0-9_-]+$')
);
create index if not exists admin1_notification_reads_read_at_idx
  on public.admin1_notification_reads(read_at desc);
alter table public.admin1_notification_reads enable row level security;
revoke all on public.admin1_notification_reads from public, anon, authenticated;
grant select, insert, update on public.admin1_notification_reads to authenticated;
drop policy if exists admin1_notification_reads_own_select on public.admin1_notification_reads;
create policy admin1_notification_reads_own_select
  on public.admin1_notification_reads for select to authenticated
  using (admin_id = auth.uid() and public.current_user_role() in ('admin1','super_admin'));
drop policy if exists admin1_notification_reads_own_insert on public.admin1_notification_reads;
create policy admin1_notification_reads_own_insert
  on public.admin1_notification_reads for insert to authenticated
  with check (admin_id = auth.uid() and public.current_user_role() in ('admin1','super_admin'));
drop policy if exists admin1_notification_reads_own_update on public.admin1_notification_reads;
create policy admin1_notification_reads_own_update
  on public.admin1_notification_reads for update to authenticated
  using (admin_id = auth.uid() and public.current_user_role() in ('admin1','super_admin'))
  with check (admin_id = auth.uid() and public.current_user_role() in ('admin1','super_admin'));

-- 4) Prevent reuse of a payment transaction ID, case-insensitively and ignoring
-- surrounding spaces. First check for historical duplicates so no existing data
-- is silently deleted or altered. If duplicates exist, this migration stops safely.
do $$
declare v_duplicates text;
begin
  select string_agg(x.tx_key || ' (' || x.row_count || ' rows)', ', ')
    into v_duplicates
  from (
    select lower(btrim(transaction_id)) as tx_key, count(*) as row_count
    from public.deposits
    where transaction_id is not null and btrim(transaction_id) <> ''
    group by lower(btrim(transaction_id))
    having count(*) > 1
    order by count(*) desc
    limit 10
  ) x;
  if v_duplicates is not null then
    raise exception 'Duplicate deposit transaction IDs already exist: %', v_duplicates
      using hint = 'Review existing duplicate deposit records manually before rerunning this migration. No existing rows were changed.';
  end if;
end $$;
create unique index if not exists deposits_transaction_id_unique_ci
  on public.deposits (lower(btrim(transaction_id)))
  where transaction_id is not null and btrim(transaction_id) <> '';

-- 5) Realtime feed for read-state changes. Existing publications are preserved.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin
      alter publication supabase_realtime add table public.admin1_notification_reads;
    exception when duplicate_object then null;
    end;
  end if;
end $$;

commit;
