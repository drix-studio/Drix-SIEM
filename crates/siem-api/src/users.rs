//! Managing accounts and roles. Every endpoint needs the ManageUsers permission.
//!
//! Two guards stop an admin from locking themselves out: you cannot delete your own
//! account, and you cannot change your own role. Another admin can still do either.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::AppState;
use crate::auth::{CurrentUser, hash_password, validate_username};
use crate::error::ApiError;
use crate::perm::Permission;

#[derive(Serialize)]
pub struct UserRow {
    username: String,
    /// This account's own permissions.
    permissions: Vec<Permission>,
    #[serde(serialize_with = "rfc3339")]
    created_at: chrono::DateTime<chrono::Utc>,
    /// True for the account making the request, so the UI can mark it and hide the
    /// delete/permission controls for it.
    you: bool,
}

#[derive(Serialize)]
pub struct RoleRow {
    id: i64,
    name: String,
    permissions: Vec<Permission>,
    builtin: bool,
}

#[derive(Serialize)]
pub struct PermissionRow {
    name: Permission,
    label: &'static str,
}

#[derive(Serialize)]
pub struct Overview {
    users: Vec<UserRow>,
    roles: Vec<RoleRow>,
    /// Every permission that exists, for the role editor.
    permissions: Vec<PermissionRow>,
}

pub async fn overview(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Overview>, ApiError> {
    user.require(Permission::ManageUsers)?;
    let (users, roles) = tokio::try_join!(state.store.users(), state.store.roles())?;
    Ok(Json(Overview {
        users: users
            .into_iter()
            .map(|u| UserRow {
                you: u.username.eq_ignore_ascii_case(&user.username),
                username: u.username,
                permissions: u.permissions,
                created_at: u.created_at,
            })
            .collect(),
        roles: roles
            .into_iter()
            .map(|r| RoleRow { id: r.id, name: r.name, permissions: r.permissions, builtin: r.builtin })
            .collect(),
        permissions: Permission::ALL.iter().map(|&p| PermissionRow { name: p, label: p.label() }).collect(),
    }))
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    /// The account's permissions. The UI fills this from a preset or by hand.
    permissions: Vec<Permission>,
}

pub async fn create_user(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Json(new): Json<NewUser>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    validate_username(&new.username).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if state.store.find_user(&new.username).await?.is_some() {
        return Err(ApiError::BadRequest("that username is taken".to_owned()));
    }
    // Hashing is slow; keep it off the async worker threads.
    let password = new.password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(anyhow::Error::from)?
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    state.store.add_user(&new.username, &hash, &new.permissions).await?;
    let detail = json!({ "username": new.username, "permissions": new.permissions });
    state.store.audit(&user.username, &user.ip.to_string(), "user.add", "success", detail).await?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub struct PermissionChange {
    permissions: Vec<Permission>,
}

pub async fn set_permissions(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(username): Path<String>,
    Json(change): Json<PermissionChange>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    // Guard against an admin stripping their own ManageUsers and locking the SIEM's
    // last administrator out; another admin can still change this account.
    if username.eq_ignore_ascii_case(&user.username) {
        return Err(ApiError::BadRequest("you cannot change your own permissions".to_owned()));
    }
    if !state.store.set_user_permissions(&username, &change.permissions).await? {
        return Err(ApiError::BadRequest("unknown user".to_owned()));
    }
    let detail = json!({ "username": username, "permissions": change.permissions });
    state.store.audit(&user.username, &user.ip.to_string(), "user.permissions", "success", detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    if username.eq_ignore_ascii_case(&user.username) {
        return Err(ApiError::BadRequest("you cannot delete your own account".to_owned()));
    }
    if !state.store.delete_user(&username).await? {
        return Err(ApiError::NotFound);
    }
    let detail = json!({ "username": username });
    state.store.audit(&user.username, &user.ip.to_string(), "user.delete", "success", detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct RoleBody {
    name: String,
    permissions: Vec<Permission>,
}

fn valid_role_name(name: &str) -> bool {
    let name = name.trim();
    (1..=32).contains(&name.chars().count())
        && name.chars().all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '_')
}

pub async fn create_role(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Json(body): Json<RoleBody>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    if !valid_role_name(&body.name) {
        return Err(ApiError::BadRequest(
            "a role name is 1-32 letters, digits, spaces, '-' or '_'".to_owned(),
        ));
    }
    if state.store.roles().await?.iter().any(|r| r.name.eq_ignore_ascii_case(body.name.trim())) {
        return Err(ApiError::BadRequest("a role with that name already exists".to_owned()));
    }
    state.store.create_role(body.name.trim(), &body.permissions).await?;
    let detail = json!({ "role": body.name.trim() });
    state.store.audit(&user.username, &user.ip.to_string(), "role.add", "success", detail).await?;
    Ok(StatusCode::CREATED)
}

pub async fn update_role(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(body): Json<RoleBody>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    if !valid_role_name(&body.name) {
        return Err(ApiError::BadRequest(
            "a role name is 1-32 letters, digits, spaces, '-' or '_'".to_owned(),
        ));
    }
    // A rename that clashes with another role.
    if state.store.roles().await?.iter().any(|r| r.id != id && r.name.eq_ignore_ascii_case(body.name.trim()))
    {
        return Err(ApiError::BadRequest("a role with that name already exists".to_owned()));
    }
    if !state.store.update_role(id, body.name.trim(), &body.permissions).await? {
        return Err(ApiError::BadRequest("that role does not exist or is built in".to_owned()));
    }
    let detail = json!({ "role": body.name.trim() });
    state.store.audit(&user.username, &user.ip.to_string(), "role.update", "success", detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_role(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    user.require(Permission::ManageUsers)?;
    match state.store.delete_role(id).await? {
        Ok(true) => {
            state
                .store
                .audit(&user.username, &user.ip.to_string(), "role.delete", "success", json!({ "id": id }))
                .await?;
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err(ApiError::NotFound),
        Err(why) => Err(ApiError::BadRequest(why.to_owned())),
    }
}

fn rfc3339<S: serde::Serializer>(time: &chrono::DateTime<chrono::Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}
