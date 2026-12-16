-- Production schema for Supabase PostgreSQL + pgvector.
-- Run in Supabase SQL editor. Enable RLS and add policies per business before real use.
create extension if not exists vector;
create table if not exists businesses(
  business_id text primary key, name text, email text, plan text default 'starter',
  plan_status text default 'active', rate_limit_per_min int default 60,
  created_at timestamptz default now());
create table if not exists api_keys(
  id bigint generated always as identity primary key, business_id text references businesses(business_id),
  key_hash text unique not null, label text, active boolean default true, created_at timestamptz default now());
create table if not exists products(
  product_id text primary key, business_id text references businesses(business_id),
  name text, price_pkr int, stock int);
create table if not exists policies(
  id bigint generated always as identity primary key, business_id text references businesses(business_id),
  policy_type text, policy_text text);
create table if not exists customers(
  customer_id text primary key, business_id text references businesses(business_id),
  name text, email text, phone text, address text);
create table if not exists orders(
  order_id text primary key, business_id text references businesses(business_id),
  customer_id text, product_id text, quantity int, status text);
create table if not exists firewall_logs(
  id bigint generated always as identity primary key, business_id text, endpoint text, source text,
  score double precision, action text, reason text, matched_rules jsonb, latency_ms double precision,
  created_at timestamptz default now());
create table if not exists usage(
  id bigint generated always as identity primary key, business_id text, endpoint text,
  created_at timestamptz default now());
-- 384 dims example for a small embedding model; change to match chosen model.
create table if not exists document_chunks(
  id bigint generated always as identity primary key, business_id text references businesses(business_id),
  title text, chunk_text text, embedding vector(384), created_at timestamptz default now());
create index if not exists document_chunks_business_idx on document_chunks(business_id);
create index if not exists document_chunks_embedding_idx
  on document_chunks using ivfflat (embedding vector_cosine_ops) with (lists=100);
-- Retrieval MUST filter by business_id (tenant isolation), e.g.:
-- select chunk_text, 1-(embedding <=> $query_embedding) as similarity
-- from document_chunks where business_id=$business_id
-- order by embedding <=> $query_embedding limit 3;
