-- Simple Banking: Supabase schema
-- Paste this whole file into Supabase > SQL Editor > New query, then click Run.

create extension if not exists pgcrypto with schema extensions;

-- ── Tables ───────────────────────────────────────────────────────────────────
create table if not exists public.cards (
  number          text primary key check (number ~ '^[0-9]{16}$'),
  pin_hash        text not null,                       -- bcrypt hash, never the PIN itself
  balance         numeric(12,2) not null default 0 check (balance >= 0),
  failed_attempts int  not null default 0,
  locked_until    timestamptz
);

create table if not exists public.transactions (
  id         bigint generated always as identity primary key,
  card       text not null references public.cards(number) on delete cascade,
  type       text not null check (type in ('Credit', 'Debit')),
  amount     numeric(12,2) not null check (amount > 0),
  note       text,
  created_at timestamptz not null default now()
);
create index if not exists transactions_card_idx on public.transactions (card, id desc);

-- Lock the tables completely: the browser can never read or write them directly.
-- The only way in is through the functions below.
alter table public.cards        enable row level security;
alter table public.transactions enable row level security;
revoke all on public.cards, public.transactions from anon, authenticated;

-- ── Helpers ──────────────────────────────────────────────────────────────────
create or replace function public.luhn_complete(partial text)
returns text language plpgsql immutable as $$
declare s int := 0; d int; i int;
begin
  for i in 1..length(partial) loop
    d := substr(partial, i, 1)::int;
    if i % 2 = 1 then
      d := d * 2;
      if d > 9 then d := d - 9; end if;
    end if;
    s := s + d;
  end loop;
  return partial || ((10 - s % 10) % 10)::text;
end $$;

-- Checks card + PIN. Returns null on success, or an error message.
-- Counts failures and locks the card for 5 minutes after 5 wrong PINs.
-- (Returns a message instead of raising, so the failure count is saved.)
create or replace function public._auth(p_card text, p_pin text)
returns text language plpgsql security definer
set search_path = public, extensions as $$
declare c public.cards;
begin
  select * into c from cards where number = p_card for update;
  if not found then return 'Wrong card number or PIN.'; end if;

  if c.locked_until is not null and c.locked_until > now() then
    return 'Too many wrong attempts. Try again in a few minutes.';
  end if;

  if c.pin_hash <> crypt(coalesce(p_pin, ''), c.pin_hash) then
    update cards
       set failed_attempts = failed_attempts + 1,
           locked_until = case when failed_attempts + 1 >= 5
                               then now() + interval '5 minutes' else null end
     where number = p_card;
    return 'Wrong card number or PIN.';
  end if;

  update cards set failed_attempts = 0, locked_until = null where number = p_card;
  return null;
end $$;

-- ── Public functions (these are what the website calls) ──────────────────────
create or replace function public.create_account()
returns jsonb language plpgsql security definer
set search_path = public, extensions as $$
declare v_card text; v_pin text;
begin
  loop
    v_card := luhn_complete('400000' || lpad(floor(random() * 1000000000)::bigint::text, 9, '0'));
    exit when not exists (select 1 from cards where number = v_card);
  end loop;
  v_pin := lpad(floor(random() * 10000)::int::text, 4, '0');
  insert into cards (number, pin_hash) values (v_card, crypt(v_pin, gen_salt('bf')));
  return jsonb_build_object('ok', true, 'card', v_card, 'pin', v_pin);
end $$;

create or replace function public.get_account(p_card text, p_pin text, p_limit int default 20)
returns jsonb language plpgsql security definer
set search_path = public, extensions as $$
declare v_err text; v_bal numeric; v_tx jsonb;
begin
  v_err := _auth(p_card, p_pin);
  if v_err is not null then return jsonb_build_object('ok', false, 'error', v_err); end if;

  select balance into v_bal from cards where number = p_card;
  select coalesce(jsonb_agg(t), '[]'::jsonb) into v_tx from (
    select type, amount, note, created_at
      from transactions where card = p_card
     order by id desc limit least(greatest(coalesce(p_limit, 20), 1), 50)
  ) t;
  return jsonb_build_object('ok', true, 'balance', v_bal, 'txns', v_tx);
end $$;

create or replace function public.add_income(p_card text, p_pin text, p_amount numeric)
returns jsonb language plpgsql security definer
set search_path = public, extensions as $$
declare v_err text; v_bal numeric;
begin
  v_err := _auth(p_card, p_pin);
  if v_err is not null then return jsonb_build_object('ok', false, 'error', v_err); end if;
  if p_amount is null or p_amount <= 0 or p_amount > 1000000000 then
    return jsonb_build_object('ok', false, 'error', 'Enter a valid positive amount.');
  end if;

  update cards set balance = balance + round(p_amount, 2) where number = p_card
    returning balance into v_bal;
  insert into transactions (card, type, amount, note)
    values (p_card, 'Credit', round(p_amount, 2), 'Income added');
  return jsonb_build_object('ok', true, 'balance', v_bal);
end $$;

create or replace function public.transfer(p_card text, p_pin text, p_to text, p_amount numeric)
returns jsonb language plpgsql security definer
set search_path = public, extensions as $$
declare v_err text; v_amt numeric; v_bal numeric;
begin
  p_to := regexp_replace(coalesce(p_to, ''), '\s', '', 'g');

  -- Lock both rows in a fixed order so two opposite transfers can't deadlock.
  perform 1 from cards where number in (p_card, p_to) order by number for update;

  v_err := _auth(p_card, p_pin);
  if v_err is not null then return jsonb_build_object('ok', false, 'error', v_err); end if;

  if p_to = p_card then
    return jsonb_build_object('ok', false, 'error', 'Cannot transfer to your own account.');
  end if;
  if p_to !~ '^[0-9]{16}$' or luhn_complete(left(p_to, 15)) <> p_to then
    return jsonb_build_object('ok', false, 'error', 'Invalid card number — Luhn check failed.');
  end if;
  if not exists (select 1 from cards where number = p_to) then
    return jsonb_build_object('ok', false, 'error', 'That card does not exist in our system.');
  end if;
  if p_amount is null or p_amount <= 0 or p_amount > 1000000000 then
    return jsonb_build_object('ok', false, 'error', 'Enter a valid positive amount.');
  end if;

  v_amt := round(p_amount, 2);
  select balance into v_bal from cards where number = p_card;
  if v_amt > v_bal then
    return jsonb_build_object('ok', false,
      'error', 'Insufficient funds. Your balance: $' || to_char(v_bal, 'FM999,999,999,990.00'));
  end if;

  update cards set balance = balance - v_amt where number = p_card;
  update cards set balance = balance + v_amt where number = p_to;
  insert into transactions (card, type, amount, note) values
    (p_card, 'Debit',  v_amt, 'Transfer to ••••'   || right(p_to, 4)),
    (p_to,   'Credit', v_amt, 'Transfer from ••••' || right(p_card, 4));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.close_account(p_card text, p_pin text)
returns jsonb language plpgsql security definer
set search_path = public, extensions as $$
declare v_err text;
begin
  v_err := _auth(p_card, p_pin);
  if v_err is not null then return jsonb_build_object('ok', false, 'error', v_err); end if;
  delete from cards where number = p_card;      -- history is removed too (cascade)
  return jsonb_build_object('ok', true);
end $$;

-- ── Permissions: only the five public functions are callable from the browser ─
revoke all on function public.luhn_complete(text)                         from public, anon, authenticated;
revoke all on function public._auth(text, text)                           from public, anon, authenticated;
revoke all on function public.create_account()                            from public;
revoke all on function public.get_account(text, text, int)                from public;
revoke all on function public.add_income(text, text, numeric)             from public;
revoke all on function public.transfer(text, text, text, numeric)         from public;
revoke all on function public.close_account(text, text)                   from public;

grant execute on function public.create_account()                         to anon, authenticated;
grant execute on function public.get_account(text, text, int)             to anon, authenticated;
grant execute on function public.add_income(text, text, numeric)          to anon, authenticated;
grant execute on function public.transfer(text, text, text, numeric)      to anon, authenticated;
grant execute on function public.close_account(text, text)                to anon, authenticated;
