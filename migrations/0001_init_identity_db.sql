-- Initial Migration Script for AUC identity_db Database
-- Creates schemas 'auth' and 'profiles' and sets up primary tables.

-- Create schemas if they do not exist
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS profiles;

-- 1. Table: auth.accounts
-- Primary user accounts storage for authentication, Argon2id hashes, and RBAC roles.
CREATE TABLE IF NOT EXISTS auth.accounts (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'User',
    status VARCHAR(50) NOT NULL DEFAULT 'Active',
    mfa_secret TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Index on email for ultra-fast login lookups
CREATE INDEX IF NOT EXISTS idx_accounts_email ON auth.accounts(email);

-- 2. Table: auth.sessions
-- Active user session tokens with expiry timestamps.
CREATE TABLE IF NOT EXISTS auth.sessions (
    token_hash TEXT PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES auth.accounts(id) ON DELETE CASCADE,
    device_info TEXT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Index on account_id for user session management
CREATE INDEX IF NOT EXISTS idx_sessions_account_id ON auth.sessions(account_id);

-- 3. Table: profiles.users
-- Anatomic profile information linked 1:1 to an account ID.
CREATE TABLE IF NOT EXISTS profiles.users (
    account_id UUID PRIMARY KEY REFERENCES auth.accounts(id) ON DELETE CASCADE,
    first_name VARCHAR(100) NULL,
    last_name VARCHAR(100) NULL,
    avatar_url TEXT NULL,
    language_code VARCHAR(10) NOT NULL DEFAULT 'it',
    timezone VARCHAR(50) NOT NULL DEFAULT 'Europe/Rome'
);
