//! How fresh the country data and blocklists are, for the settings page.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;

#[derive(Debug, Serialize, Deserialize)]
pub struct Source {
    /// A blocklist's name, or "geo" for the country data.
    name: String,
    category: String,
    networks: u64,
    /// When the copy in use was downloaded, UTC.
    #[serde(rename(deserialize = "loaded"))]
    loaded_at: String,
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Vec<Source>>, ApiError> {
    user.require(Permission::ViewDevices)?;
    // Only the newest copy of each list counts; older ones wait for their TTL.
    let sql = "SELECT list AS name, any(category) AS category, count() AS networks,
                      toString(loaded_at) AS loaded
               FROM siem.intel_networks
               WHERE (list, loaded_at) IN (SELECT list, max(loaded_at) FROM siem.intel_networks GROUP BY list)
               GROUP BY list, loaded_at
               UNION ALL
               SELECT 'geo' AS name, 'country' AS category, count() AS networks, toString(loaded_at) AS loaded
               FROM siem.geo_networks
               WHERE loaded_at = (SELECT max(loaded_at) FROM siem.geo_networks)
               GROUP BY loaded_at
               ORDER BY name";
    Ok(Json(state.clickhouse.select(sql, &[]).await?))
}
