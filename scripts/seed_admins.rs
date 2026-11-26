#!/usr/bin/env -S cargo +nightly -Zscript
//! Seed script for creating CEO and CTO admin accounts.
//! 
//! Run with: cargo run --bin seed-admins
//! Or manually generate the hash and use the SQL below.
//!
//! This file is a reference — the actual seeding is done via SQL migration.

fn main() {
    println!("Use the SQL migration at migrations/005_seed_admin_accounts.sql");
    println!("Or run the server and use the /register endpoint + manual DB update.");
}
