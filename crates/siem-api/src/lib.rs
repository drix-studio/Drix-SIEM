//! The web API: login, sessions, audit log and event search. Also serves the
//! built frontend, so browser and API share one origin and no CORS is needed.
//!
//! Two databases, on purpose:
//! * **ClickHouse** holds events. This service only has a read-only user for it.
//! * **SQLite** holds users, sessions and the audit log: small data that needs
//!   transactions and updates, which ClickHouse is bad at. It also means that
//!   whoever gets into ClickHouse still cannot touch accounts or the audit log.

pub mod account;
pub mod app;
pub mod audit;
pub mod auth;
pub mod config;
pub mod error;
pub mod search;
pub mod store;
pub mod summary;
