use super::*;

pub(crate) async fn flows(
    State(state): State<CollectorState>,
    query: Result<Query<FlowQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let options = match parse_flow_page_options(&query) {
        Ok(options) => options,
        Err(response) => return *response,
    };
    let inner = state.query();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.flows(&inner, &query, &options)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        if let Err(name) = validate_flow_filters(&query) {
            return flow_query_error(name);
        }
        return query_flow_page_clickhouse(clickhouse, &inner.classifier, &query, &options)
            .map(|(items, next_cursor)| {
                Json(json!({
                    "schema_version": SCHEMA_VERSION,
                    "data": items,
                    "pagination": {
                        "limit": options.limit,
                        "next_cursor": next_cursor,
                        "sort": options.sort_name,
                        "order": if options.descending { "desc" } else { "asc" },
                    }
                }))
                .into_response()
            })
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

pub(crate) async fn flow_detail(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
) -> Response {
    if id.trim().is_empty() {
        return api_error(StatusCode::NOT_FOUND, "not_found", "flow was not found");
    }
    let inner = state.query();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| queries.flow_detail(&inner, &id));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return match query_flow_detail_clickhouse(clickhouse, &inner.classifier, &id) {
            Ok(Some(item)) => api_ok(item),
            Ok(None) => api_error(StatusCode::NOT_FOUND, "not_found", "flow was not found"),
            Err(error) => storage_error(error),
        };
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

pub(crate) fn parse_flow_page_options(query: &FlowQuery) -> Result<FlowPageOptions, Box<Response>> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "limit must be between 1 and 200",
        )));
    }
    let (sort_column, sort_name) = match query.sort.as_deref().unwrap_or("last_seen") {
        "last_seen" => ("f.last_seen_at", "last_seen"),
        "started" => ("f.started_at", "started"),
        "download" => ("f.download_bytes", "download"),
        "upload" => ("f.upload_bytes", "upload"),
        "duration" => (
            "(COALESCE(f.ended_at, f.last_seen_at) - f.started_at)",
            "duration",
        ),
        _ => {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_sort",
                "sort must be one of last_seen, started, download, upload, or duration",
            )));
        }
    };
    let descending = match query.order.as_deref().unwrap_or("desc") {
        "desc" => true,
        "asc" => false,
        _ => {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_sort",
                "order must be asc or desc",
            )));
        }
    };
    let cursor = query
        .cursor
        .as_deref()
        .map(parse_flow_cursor)
        .transpose()
        .map_err(|message| {
            Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_cursor",
                message,
            ))
        })?;
    Ok(FlowPageOptions {
        limit,
        sort_column,
        sort_name,
        descending,
        cursor,
    })
}

pub(crate) fn query_flow_page_clickhouse(
    clickhouse: &netqmon_storage::ClickHouseStorage,
    classifier: &crate::classifier::ClassifierHandle,
    query: &FlowQuery,
    options: &FlowPageOptions,
) -> netqmon_storage::StorageResult<(Vec<Value>, Option<String>)> {
    let mut clauses = Vec::new();
    if let Some(search) = non_empty(query.search.as_deref()) {
        if let Ok(ip) = search.parse::<IpAddr>() {
            let ip_hex = netqmon_storage::to_hex(&ip_bytes(ip));
            let ip_hex = clickhouse_quote(&ip_hex);
            clauses.push(format!(
                "(f.client_ip = '{ip_hex}' OR f.remote_ip = '{ip_hex}')"
            ));
        } else {
            let pattern = clickhouse_quote(&format!("%{}%", search.to_lowercase()));
            clauses.push(format!(
                "(lower(coalesce(f.domain, '')) LIKE '{pattern}' OR lower(coalesce(f.application_id, '')) LIKE '{pattern}' OR lower(coalesce(d.display_name, d.hostname, '')) LIKE '{pattern}' OR lower(coalesce(d.mac, '')) LIKE '{pattern}')"
            ));
        }
    }
    if let Some(client) = non_empty(query.client.as_deref()) {
        if let Ok(id) = client.parse::<i64>() {
            clauses.push(format!("f.device_id = {id}"));
        } else if let Ok(ip) = client.parse::<IpAddr>() {
            let ip_hex = clickhouse_quote(&netqmon_storage::to_hex(&ip_bytes(ip)));
            clauses.push(format!("f.client_ip = '{ip_hex}'"));
        } else {
            let pattern = clickhouse_quote(&format!(
                "%{}%",
                client.to_lowercase().replace([':', '-'], "")
            ));
            clauses.push(format!(
                "(lower(coalesce(d.display_name, d.hostname, '')) LIKE '{pattern}' OR lower(coalesce(d.mac, '')) LIKE '{pattern}')"
            ));
        }
    }
    for (value, column) in [
        (query.application.as_deref(), "f.application_id"),
        (query.organization.as_deref(), "f.organization_id"),
        (query.detected_protocol.as_deref(), "f.protocol_id"),
    ] {
        if let Some(value) = non_empty(value) {
            clauses.push(format!(
                "lower(coalesce({column}, 'unknown')) = '{}'",
                clickhouse_quote(&value.to_lowercase())
            ));
        }
    }
    if let Some(domain) = non_empty(query.domain.as_deref()) {
        clauses.push(format!(
            "lower(coalesce(f.domain, '')) LIKE '{}'",
            clickhouse_quote(&format!("%{}%", domain.to_lowercase()))
        ));
    }
    if let Some(ip) = non_empty(query.ip.as_deref()) {
        let ip = ip
            .parse::<IpAddr>()
            .expect("flow_filters validates IP filters");
        let ip_hex = clickhouse_quote(&netqmon_storage::to_hex(&ip_bytes(ip)));
        clauses.push(format!("f.remote_ip = '{ip_hex}'"));
    }
    if let Some(protocol) = non_empty(query.protocol.as_deref()) {
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "tcp" => 6,
            "udp" => 17,
            value => value
                .parse::<u8>()
                .expect("flow_filters validates protocols"),
        };
        clauses.push(format!("f.protocol = {protocol}"));
    }
    if let Some(port) = query.port {
        clauses.push(format!(
            "(f.client_port = {port} OR f.remote_port = {port})"
        ));
    }
    if let Some(direction) = non_empty(query.direction.as_deref()) {
        let direction = match direction.to_ascii_lowercase().as_str() {
            "unknown" => 0,
            "upload" => 1,
            "download" => 2,
            _ => unreachable!("flow_filters validates directions"),
        };
        clauses.push(format!("f.direction = {direction}"));
    }
    if let Some(scope) = non_empty(query.scope.as_deref()) {
        let scope = match scope.to_ascii_lowercase().as_str() {
            "internet" => netqmon_protocol::v1::FlowScope::Internet as i64,
            "internal" => netqmon_protocol::v1::FlowScope::Internal as i64,
            "tunnel" => netqmon_protocol::v1::FlowScope::Tunnel as i64,
            "unknown" => netqmon_protocol::v1::FlowScope::Unknown as i64,
            _ => unreachable!("flow_filters validates scopes"),
        };
        clauses.push(format!("f.scope = {scope}"));
    }
    if let Some(path_type) = non_empty(query.path_type.as_deref()) {
        let path_type = match path_type.to_ascii_lowercase().as_str() {
            "forwarded" => netqmon_protocol::v1::PathType::Forwarded as i64,
            "internal" => netqmon_protocol::v1::PathType::Internal as i64,
            "tunnel" => netqmon_protocol::v1::PathType::Tunnel as i64,
            "unknown" => netqmon_protocol::v1::PathType::Unknown as i64,
            _ => unreachable!("flow_filters validates path types"),
        };
        clauses.push(format!("f.path_type = {path_type}"));
    }
    if let Some(nat) = non_empty(query.nat.as_deref()) {
        let nat = match nat.to_ascii_lowercase().as_str() {
            "none" => netqmon_protocol::v1::NatType::None as i64,
            "snat" => netqmon_protocol::v1::NatType::Snat as i64,
            "dnat" => netqmon_protocol::v1::NatType::Dnat as i64,
            "both" => netqmon_protocol::v1::NatType::Both as i64,
            "unknown" => netqmon_protocol::v1::NatType::Unknown as i64,
            _ => unreachable!("flow_filters validates NAT types"),
        };
        clauses.push(format!("f.nat = {nat}"));
    }
    if query.from.is_some() || query.to.is_some() {
        let from = to_i64(query.from.unwrap_or(0));
        let to = to_i64(query.to.unwrap_or_else(now_ms));
        clauses.push(format!(
            "f.last_seen_at >= {from} AND f.last_seen_at < {to}"
        ));
    }
    if let Some(cursor) = options.cursor.as_ref() {
        let comparison = if options.descending { "<" } else { ">" };
        clauses.push(format!(
            "({column} {comparison} {value} OR ({column} = {value} AND f.id > '{id}'))",
            column = options.sort_column,
            value = cursor.sort_value,
            id = clickhouse_quote(&cursor.id),
        ));
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let order = if options.descending { "DESC" } else { "ASC" };
    let limit = u64::from(options.limit) + 1;
    let sql = format!(
        "SELECT f.id, f.client_ip, f.client_port, f.remote_ip, f.remote_port, f.protocol,
                f.direction, f.domain, f.organization_id, f.application_id, f.category_id,
                f.traffic_role, f.protocol_id, f.organization_confidence, f.application_confidence,
                f.protocol_confidence, f.classification_confidence,
                f.classification_reason, f.classification_evidence_json, f.upload_bytes,
                f.download_bytes, f.packets, f.started_at, f.last_seen_at, f.ended_at,
                f.device_id, coalesce(d.display_name, d.hostname, '') AS client_name, d.mac,
                COALESCE(d.device_type_override, d.device_type) AS device_type, d.model, d.vendor, d.os_family,
                f.scope, f.path_type, f.nat, f.source_segment, f.destination_segment,
                {sort_column} AS cursor_value
         FROM flow_sessions AS f FINAL LEFT JOIN devices AS d FINAL ON d.id = f.device_id{where_clause}
         ORDER BY {sort_column} {order}, f.id ASC LIMIT {limit} FORMAT JSON",
        sort_column = options.sort_column,
    );
    let result = clickhouse.client().query_json(&sql)?;
    let mut items = result["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| clickhouse_flow_row_json(row, classifier, true))
        .collect::<Vec<_>>();
    let has_more = items.len() > options.limit as usize;
    items.truncate(options.limit as usize);
    let next_cursor = has_more
        .then(|| flow_cursor_for(items.last().expect("extra row implies a non-empty page")));
    for item in &mut items {
        item.as_object_mut()
            .expect("flow result is an object")
            .remove("cursor_value");
    }
    Ok((items, next_cursor))
}

pub(crate) fn query_flow_detail_clickhouse(
    clickhouse: &netqmon_storage::ClickHouseStorage,
    classifier: &crate::classifier::ClassifierHandle,
    id: &str,
) -> netqmon_storage::StorageResult<Option<Value>> {
    let sql = format!(
        "SELECT f.id, f.client_ip, f.client_port, f.remote_ip, f.remote_port, f.protocol,
                f.direction, f.domain, f.organization_id, f.application_id, f.category_id,
                f.traffic_role, f.protocol_id, f.organization_confidence, f.application_confidence,
                f.protocol_confidence, f.classification_confidence,
                f.classification_reason, f.classification_evidence_json, f.upload_bytes,
                f.download_bytes, f.packets, f.started_at, f.last_seen_at, f.ended_at,
                f.device_id, coalesce(d.display_name, d.hostname, '') AS client_name, d.mac,
                COALESCE(d.device_type_override, d.device_type) AS device_type, d.model, d.vendor, d.os_family,
                f.scope, f.path_type, f.nat, f.source_segment, f.destination_segment
         FROM flow_sessions AS f FINAL LEFT JOIN devices AS d FINAL ON d.id = f.device_id
         WHERE f.id = '{}'
         LIMIT 1 FORMAT JSON",
        clickhouse_quote(id),
    );
    let result = clickhouse.client().query_json(&sql)?;
    Ok(result["data"]
        .as_array()
        .and_then(|rows| rows.first())
        .map(|row| clickhouse_flow_row_json(row, classifier, false)))
}

pub(crate) fn clickhouse_flow_row_json(
    row: &Value,
    classifier: &crate::classifier::ClassifierHandle,
    include_cursor_value: bool,
) -> Value {
    let client_ip = netqmon_storage::from_hex(row["client_ip"].as_str().unwrap_or_default())
        .unwrap_or_default();
    let remote_ip = netqmon_storage::from_hex(row["remote_ip"].as_str().unwrap_or_default())
        .unwrap_or_default();
    let application = row["application_id"].as_str().unwrap_or("unknown");
    let organization = row["organization_id"].as_str().unwrap_or("unknown");
    let category = row["category_id"].as_str().unwrap_or("unknown");
    let traffic_role = row["traffic_role"].as_str().unwrap_or("unknown");
    let protocol_id = row["protocol_id"].as_str().unwrap_or("unknown");
    let application_metadata = classifier.application_metadata(application);
    let organization_metadata = classifier.organization_metadata(organization);
    let client_mac = netqmon_storage::from_hex(row["mac"].as_str().unwrap_or_default())
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| format_mac(&value));
    let number = |name: &str| {
        row[name]
            .as_i64()
            .or_else(|| row[name].as_str().and_then(|value| value.parse().ok()))
            .unwrap_or(0)
    };
    let optional_number = |name: &str| {
        row.get(name).filter(|value| !value.is_null()).map(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|number| number.parse().ok()))
                .unwrap_or(0)
        })
    };
    let decimal = |name: &str| {
        row[name]
            .as_f64()
            .or_else(|| row[name].as_str().and_then(|value| value.parse().ok()))
            .unwrap_or(0.0)
    };
    let mut item = json!({
        "id": row["id"].as_str().unwrap_or_default(),
        "client_ip": format_ip(&client_ip),
        "client_port": number("client_port"),
        "remote_ip": format_ip(&remote_ip),
        "remote_port": number("remote_port"),
        "protocol": number("protocol"),
        "direction": number("direction"),
        "domain": row["domain"].as_str(),
        "organization": organization,
        "organization_name": organization_metadata.as_ref().map(|value| value.name.clone()),
        "application": application,
        "application_name": application_metadata.as_ref().map(|value| value.name.clone()),
        "icon": icon_json(application_metadata),
        "category": category,
        "traffic_role": traffic_role,
        "protocol_id": protocol_id,
        "organization_confidence": decimal("organization_confidence"),
        "application_confidence": decimal("application_confidence"),
        "protocol_confidence": decimal("protocol_confidence"),
        "confidence": decimal("classification_confidence"),
        "reason": row["classification_reason"].as_str().unwrap_or("no matching rule"),
        "evidence": row["classification_evidence_json"].as_str().filter(|value| !value.is_empty()).unwrap_or("[]"),
        "upload_bytes": number("upload_bytes"),
        "download_bytes": number("download_bytes"),
        "packets": number("packets"),
        "started_at": number("started_at"),
        "last_seen": number("last_seen_at"),
        "ended_at": optional_number("ended_at"),
        "client_id": optional_number("device_id"),
        "client_name": row["client_name"].as_str().unwrap_or_default(),
        "client_mac": client_mac,
        "client_identity": {
            "device_type": row["device_type"].as_str(),
            "model": row["model"].as_str(),
            "vendor": row["vendor"].as_str(),
            "os_family": row["os_family"].as_str(),
        },
        "scope": flow_scope_name(number("scope") as i32),
        "path_type": flow_path_name(number("path_type") as i32),
        "nat": flow_nat_name(number("nat") as i32),
        "source_segment": row["source_segment"].as_str().unwrap_or_default(),
        "destination_segment": row["destination_segment"].as_str().unwrap_or_default(),
    });
    if include_cursor_value {
        item["cursor_value"] = json!(number("cursor_value"));
    }
    item
}

pub(crate) fn clickhouse_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

pub(crate) fn validate_flow_filters(query: &FlowQuery) -> Result<(), &'static str> {
    if let Some(ip) = non_empty(query.ip.as_deref()) {
        ip.parse::<IpAddr>().map_err(|_| "invalid_ip")?;
    }
    if let Some(protocol) = non_empty(query.protocol.as_deref()) {
        match protocol.to_ascii_lowercase().as_str() {
            "tcp" | "udp" => {}
            value => {
                value.parse::<u8>().map_err(|_| "invalid_protocol")?;
            }
        }
    }
    if let Some(direction) = non_empty(query.direction.as_deref())
        && !matches!(
            direction.to_ascii_lowercase().as_str(),
            "unknown" | "upload" | "download"
        )
    {
        return Err("invalid_direction");
    }
    if let Some(scope) = non_empty(query.scope.as_deref())
        && !matches!(
            scope.to_ascii_lowercase().as_str(),
            "internet" | "internal" | "tunnel" | "unknown"
        )
    {
        return Err("invalid_scope");
    }
    if let Some(path_type) = non_empty(query.path_type.as_deref())
        && !matches!(
            path_type.to_ascii_lowercase().as_str(),
            "forwarded" | "internal" | "tunnel" | "unknown"
        )
    {
        return Err("invalid_path_type");
    }
    if let Some(nat) = non_empty(query.nat.as_deref())
        && !matches!(
            nat.to_ascii_lowercase().as_str(),
            "none" | "snat" | "dnat" | "both" | "unknown"
        )
    {
        return Err("invalid_nat");
    }
    if query.from.is_some() || query.to.is_some() {
        let from = query.from.unwrap_or(0);
        let to = query.to.unwrap_or_else(now_ms);
        if from >= to || to > i64::MAX as u64 {
            return Err("invalid_time_range");
        }
    }
    Ok(())
}

pub(crate) fn flow_cursor_for(item: &Value) -> String {
    format!(
        "{}|{}",
        item["cursor_value"].as_i64().unwrap_or_default(),
        item["id"].as_str().unwrap_or_default()
    )
}

pub(crate) fn flow_scope_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::FlowScope::try_from(value) {
        Ok(netqmon_protocol::v1::FlowScope::Internet) => "internet",
        Ok(netqmon_protocol::v1::FlowScope::Internal) => "internal",
        Ok(netqmon_protocol::v1::FlowScope::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

pub(crate) fn flow_path_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::PathType::try_from(value) {
        Ok(netqmon_protocol::v1::PathType::Forwarded) => "forwarded",
        Ok(netqmon_protocol::v1::PathType::Internal) => "internal",
        Ok(netqmon_protocol::v1::PathType::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

pub(crate) fn flow_nat_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::NatType::try_from(value) {
        Ok(netqmon_protocol::v1::NatType::None) => "none",
        Ok(netqmon_protocol::v1::NatType::Snat) => "snat",
        Ok(netqmon_protocol::v1::NatType::Dnat) => "dnat",
        Ok(netqmon_protocol::v1::NatType::Both) => "both",
        _ => "unknown",
    }
}

pub(crate) fn flow_query_error(name: &str) -> Response {
    let (code, message) = match name {
        "invalid_ip" => ("invalid_ip", "ip must be a valid IPv4 or IPv6 address"),
        "invalid_protocol" => (
            "invalid_protocol",
            "protocol must be tcp, udp, or an IP protocol number",
        ),
        "invalid_direction" => (
            "invalid_direction",
            "direction must be upload, download, or unknown",
        ),
        "invalid_scope" => (
            "invalid_scope",
            "scope must be internet, internal, tunnel, or unknown",
        ),
        "invalid_path_type" => (
            "invalid_path_type",
            "path_type must be forwarded, internal, tunnel, or unknown",
        ),
        "invalid_nat" => (
            "invalid_nat",
            "nat must be none, snat, dnat, both, or unknown",
        ),
        "invalid_time_range" => ("invalid_time_range", "from must be less than to"),
        _ => ("invalid_query", "Flow query is invalid"),
    };
    api_error(StatusCode::BAD_REQUEST, code, message)
}

pub(crate) fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

pub(crate) fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

pub(crate) fn parse_flow_cursor(value: &str) -> Result<FlowCursor, &'static str> {
    let Some((sort_value, id)) = value.split_once('|') else {
        return Err("cursor is malformed");
    };
    let sort_value = sort_value
        .parse::<i64>()
        .map_err(|_| "cursor is malformed")?;
    if id.is_empty() {
        return Err("cursor is malformed");
    }
    Ok(FlowCursor {
        sort_value,
        id: id.to_owned(),
    })
}
