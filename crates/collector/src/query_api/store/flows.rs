use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

pub(super) use netqmon_storage::engine::session_id_string;
use netqmon_storage::engine::{DeviceId, DictionaryKind, FlowSessionRecord};
use serde_json::{Value, json};

use super::*;
use crate::QueryContext;

#[derive(Clone)]
struct ClientDeviceMeta {
    sqlite_id: i64,
    name: String,
    mac: Vec<u8>,
    mac_text: String,
    mac_compact_lower: String,
    device_type: Option<String>,
    model: Option<String>,
    vendor: Option<String>,
    os_family: Option<String>,
}

struct ParsedFlowFilters {
    search_ip: Option<IpAddr>,
    search_lower: Option<String>,
    client_id: Option<i64>,
    client_ip: Option<IpAddr>,
    client_text_lower: Option<String>,
    client_mac_lower: Option<String>,
    application_lower: Option<String>,
    organization_lower: Option<String>,
    detected_protocol_lower: Option<String>,
    domain_lower: Option<String>,
    ip: Option<IpAddr>,
    protocol: Option<u8>,
    port: Option<u16>,
    direction: Option<i32>,
    scope: Option<i32>,
    path_type: Option<i32>,
    nat: Option<i32>,
    window: Option<(u64, u64)>,
}

impl ParsedFlowFilters {
    fn parse(query: &FlowQuery) -> Result<Self, &'static str> {
        let search = non_empty(query.search.as_deref());
        let (search_ip, search_lower) = match search {
            Some(s) => match s.parse::<IpAddr>() {
                Ok(ip) => (Some(ip), None),
                Err(_) => (None, Some(s.to_lowercase())),
            },
            None => (None, None),
        };
        let client = non_empty(query.client.as_deref());
        let (client_id, client_ip, client_text_lower, client_mac_lower) = match client {
            Some(c) => {
                if let Ok(id) = c.parse::<i64>() {
                    (Some(id), None, None, None)
                } else if let Ok(ip) = c.parse::<IpAddr>() {
                    (None, Some(ip), None, None)
                } else {
                    (
                        None,
                        None,
                        Some(c.to_lowercase()),
                        Some(c.to_lowercase().replace([':', '-'], "")),
                    )
                }
            }
            None => (None, None, None, None),
        };
        let ip = non_empty(query.ip.as_deref())
            .map(|value| value.parse::<IpAddr>().map_err(|_| "invalid_ip"))
            .transpose()?;
        let protocol = non_empty(query.protocol.as_deref())
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "tcp" => Ok(6_u8),
                "udp" => Ok(17_u8),
                other => other.parse::<u8>().map_err(|_| "invalid_protocol"),
            })
            .transpose()?;
        let direction = non_empty(query.direction.as_deref())
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "unknown" => Ok(0_i32),
                "upload" => Ok(1_i32),
                "download" => Ok(2_i32),
                _ => Err("invalid_direction"),
            })
            .transpose()?;
        let scope = non_empty(query.scope.as_deref())
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "internet" => Ok(netqmon_protocol::v1::FlowScope::Internet as i32),
                "internal" => Ok(netqmon_protocol::v1::FlowScope::Internal as i32),
                "tunnel" => Ok(netqmon_protocol::v1::FlowScope::Tunnel as i32),
                "unknown" => Ok(netqmon_protocol::v1::FlowScope::Unknown as i32),
                _ => Err("invalid_scope"),
            })
            .transpose()?;
        let path_type = non_empty(query.path_type.as_deref())
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "forwarded" => Ok(netqmon_protocol::v1::PathType::Forwarded as i32),
                "internal" => Ok(netqmon_protocol::v1::PathType::Internal as i32),
                "tunnel" => Ok(netqmon_protocol::v1::PathType::Tunnel as i32),
                "unknown" => Ok(netqmon_protocol::v1::PathType::Unknown as i32),
                _ => Err("invalid_path_type"),
            })
            .transpose()?;
        let nat = non_empty(query.nat.as_deref())
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "none" => Ok(netqmon_protocol::v1::NatType::None as i32),
                "snat" => Ok(netqmon_protocol::v1::NatType::Snat as i32),
                "dnat" => Ok(netqmon_protocol::v1::NatType::Dnat as i32),
                "both" => Ok(netqmon_protocol::v1::NatType::Both as i32),
                "unknown" => Ok(netqmon_protocol::v1::NatType::Unknown as i32),
                _ => Err("invalid_nat"),
            })
            .transpose()?;
        let window = if query.from.is_some() || query.to.is_some() {
            let from = query.from.unwrap_or(0);
            let to = query.to.unwrap_or_else(now_ms);
            if from >= to || to > i64::MAX as u64 {
                return Err("invalid_time_range");
            }
            Some((from, to))
        } else {
            None
        };
        Ok(Self {
            search_ip,
            search_lower,
            client_id,
            client_ip,
            client_text_lower,
            client_mac_lower,
            application_lower: non_empty(query.application.as_deref()).map(str::to_lowercase),
            organization_lower: non_empty(query.organization.as_deref()).map(str::to_lowercase),
            detected_protocol_lower: non_empty(query.detected_protocol.as_deref())
                .map(str::to_lowercase),
            domain_lower: non_empty(query.domain.as_deref()).map(str::to_lowercase),
            ip,
            protocol,
            port: query.port,
            direction,
            scope,
            path_type,
            nat,
            window,
        })
    }

    fn matches(&self, record: &FlowSessionRecord<'_>, client: Option<&ClientDeviceMeta>) -> bool {
        let fact = record.fact;
        let attr = record.attribution;
        if let Some(ip) = self.search_ip
            && fact.key.client_ip != ip
            && fact.key.remote_ip != ip
        {
            return false;
        }
        if let Some(pattern) = &self.search_lower {
            let domain_match = attr
                .domain
                .as_deref()
                .unwrap_or_default()
                .to_lowercase()
                .contains(pattern);
            let (eff_app, _) = effective_application_id(&attr.application_id, &attr.protocol_id);
            let app_match = eff_app.to_lowercase().contains(pattern);
            let client_match = client.is_some_and(|c| {
                c.name.to_lowercase().contains(pattern) || c.mac_compact_lower.contains(pattern)
            });
            if !domain_match && !app_match && !client_match {
                return false;
            }
        }
        if let Some(cid) = self.client_id
            && client.is_none_or(|c| c.sqlite_id != cid)
        {
            return false;
        }
        if let Some(ip) = self.client_ip
            && fact.key.client_ip != ip
        {
            return false;
        }
        if let (Some(text_pat), Some(mac_pat)) = (&self.client_text_lower, &self.client_mac_lower) {
            let matches_client = client.is_some_and(|c| {
                c.name.to_lowercase().contains(text_pat) || c.mac_compact_lower.contains(mac_pat)
            });
            if !matches_client {
                return false;
            }
        }
        if let Some(filter_app) = &self.application_lower {
            let (eff_app, _) = effective_application_id(&attr.application_id, &attr.protocol_id);
            if eff_app.to_lowercase() != *filter_app {
                return false;
            }
        }
        if let Some(filter_org) = &self.organization_lower {
            let org = if attr.organization_id.is_empty() {
                "unknown"
            } else {
                attr.organization_id.as_str()
            };
            if org.to_lowercase() != *filter_org {
                return false;
            }
        }
        if let Some(filter_proto) = &self.detected_protocol_lower {
            let proto = if attr.protocol_id.is_empty() {
                "unknown"
            } else {
                attr.protocol_id.as_str()
            };
            if proto.to_lowercase() != *filter_proto {
                return false;
            }
        }
        if let Some(domain_pat) = &self.domain_lower
            && !attr
                .domain
                .as_deref()
                .unwrap_or_default()
                .to_lowercase()
                .contains(domain_pat)
        {
            return false;
        }
        if let Some(ip) = self.ip
            && fact.key.remote_ip != ip
        {
            return false;
        }
        if let Some(protocol) = self.protocol
            && fact.key.protocol != protocol
        {
            return false;
        }
        if let Some(port) = self.port
            && fact.key.client_port != port
            && fact.key.remote_port != port
        {
            return false;
        }
        if let Some(direction) = self.direction
            && (fact.key.direction as i32) != direction
        {
            return false;
        }
        if let Some(scope) = self.scope
            && (fact.scope as i32) != scope
        {
            return false;
        }
        if let Some(path_type) = self.path_type
            && record.path_type != path_type
        {
            return false;
        }
        if let Some(nat) = self.nat
            && record.nat != nat
        {
            return false;
        }
        if let Some((from, to)) = self.window
            && (fact.last_seen_at_ms < from || fact.last_seen_at_ms >= to)
        {
            return false;
        }
        true
    }
}

impl StoreQueries {
    fn load_client_device_map(
        &self,
        connection: &Connection,
    ) -> Result<HashMap<DeviceId, ClientDeviceMeta>, ApiError> {
        let mut stmt = connection.prepare(
            "SELECT d.id, d.gateway_id, d.mac, COALESCE(d.display_name, d.hostname, ''),
                    COALESCE(d.device_type_override, d.device_type), d.model, d.vendor, d.os_family
             FROM devices d",
        )?;
        let rows = stmt.query_map([], |row| {
            let sqlite_id: i64 = row.get(0)?;
            let gateway_id: String = row.get(1)?;
            let mac: Vec<u8> = row.get(2)?;
            let name: String = row.get(3)?;
            let device_type: Option<String> = row.get(4)?;
            let model: Option<String> = row.get(5)?;
            let vendor: Option<String> = row.get(6)?;
            let os_family: Option<String> = row.get(7)?;
            Ok((
                gateway_id,
                mac,
                sqlite_id,
                name,
                device_type,
                model,
                vendor,
                os_family,
            ))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (gateway_id, mac, sqlite_id, name, device_type, model, vendor, os_family) = row?;
            if let Some(v2_id) = self.backend.device_id(&gateway_id, &mac) {
                let mac_compact_lower = mac
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                map.insert(
                    v2_id,
                    ClientDeviceMeta {
                        sqlite_id,
                        name,
                        mac_text: format_mac(&mac),
                        mac,
                        mac_compact_lower,
                        device_type,
                        model,
                        vendor,
                        os_family,
                    },
                );
            }
        }
        Ok(map)
    }

    pub(in crate::query_api) fn flows(
        &self,
        inner: &QueryContext<'_>,
        query: &FlowQuery,
        options: &FlowPageOptions,
    ) -> Response {
        let filters = match ParsedFlowFilters::parse(query) {
            Ok(filters) => filters,
            Err(code) => return flow_query_error(code),
        };
        let result = (|| -> Result<Response, ApiError> {
            let budget = self.engine.session_scan_budget();
            let indexed = options.sort_name == "last_seen";
            let records: Box<dyn Iterator<Item = _>> = if indexed {
                Box::new(
                    self.backend
                        .last_seen_session_records(
                            &budget,
                            options
                                .cursor
                                .as_ref()
                                .map(|cursor| (cursor.sort_value, cursor.id.as_str())),
                            options.descending,
                            filters.window,
                        )?
                        .map(|entry| entry.map(|(id, record)| (Some(id), record))),
                )
            } else {
                Box::new(
                    self.backend
                        .bounded_session_records(&budget)?
                        .map(|entry| entry.map(|record| (None, record))),
                )
            };
            let clients = self.load_client_device_map(inner.storage.connection())?;
            let limit = options.limit as usize;
            let mut matched = BTreeMap::new();
            for record in records {
                let (indexed_id, record) = record?;
                let fact = record.fact;
                let client = (fact.device_id != DeviceId::UNIDENTIFIED)
                    .then(|| clients.get(&fact.device_id))
                    .flatten();
                if !filters.matches(&record, client) {
                    continue;
                }
                let sort_value = sort_value_for(&record, options.sort_name);
                let id = if let Some(id) = indexed_id {
                    id.to_owned()
                } else {
                    let gateway = self.resolve(DictionaryKind::Gateway, fact.key.gateway_id.0)?;
                    session_id_string(&fact.key, gateway)
                };
                if let Some(cursor) = options.cursor.as_ref() {
                    let after_cursor = if options.descending {
                        sort_value < cursor.sort_value
                            || (sort_value == cursor.sort_value && id > cursor.id)
                    } else {
                        sort_value > cursor.sort_value
                            || (sort_value == cursor.sort_value && id > cursor.id)
                    };
                    if !after_cursor {
                        continue;
                    }
                }
                // Complementing the primary key reverses its order, including at i64::MIN.
                let sort_key = if options.descending {
                    !sort_value
                } else {
                    sort_value
                };
                keep_first(&mut matched, limit + 1, (sort_key, id), (record, client));
                if indexed && matched.len() > limit {
                    break;
                }
            }
            let next_cursor = if matched.len() > limit {
                matched.pop_last();
                matched.last_key_value().map(|((_, id), (record, _))| {
                    let sort_value = sort_value_for(record, options.sort_name);
                    format!("{sort_value}|{id}")
                })
            } else {
                None
            };
            let items: Vec<_> = matched
                .into_iter()
                .map(|((_, id), (record, client))| {
                    full_flow_json(&id, record, client, &inner.classifier)
                })
                .collect();
            budget.check_deadline()?;
            Ok(Json(json!({
                "schema_version": SCHEMA_VERSION,
                "data": items,
                "pagination": {
                    "limit": options.limit,
                    "next_cursor": next_cursor,
                    "sort": options.sort_name,
                    "order": if options.descending { "desc" } else { "asc" },
                }
            }))
            .into_response())
        })();
        respond(result)
    }
}

pub(super) fn keep_first<K: Ord, V>(rows: &mut BTreeMap<K, V>, limit: usize, key: K, value: V) {
    rows.insert(key, value);
    if rows.len() > limit {
        rows.pop_last();
    }
}

fn sort_value_for(record: &FlowSessionRecord<'_>, sort_name: &str) -> i64 {
    let fact = record.fact;
    match sort_name {
        "started" => to_i64(fact.key.started_at_ms),
        "download" => to_i64(fact.download_bytes),
        "upload" => to_i64(fact.upload_bytes),
        "duration" => to_i64(
            fact.ended_at_ms
                .unwrap_or(fact.last_seen_at_ms)
                .saturating_sub(fact.key.started_at_ms),
        ),
        _ => to_i64(fact.last_seen_at_ms),
    }
}

fn full_flow_json(
    id: &str,
    record: FlowSessionRecord<'_>,
    client: Option<&ClientDeviceMeta>,
    classifier: &crate::classifier::ClassifierHandle,
) -> Value {
    let fact = record.fact;
    let attr = record.attribution;
    // The flow DTO reports raw attribution. Application queries and search use
    // the effective application group derived from application and protocol IDs.
    let application = if attr.application_id.is_empty() {
        "unknown"
    } else {
        attr.application_id.as_str()
    };
    let organization = if attr.organization_id.is_empty() {
        "unknown"
    } else {
        attr.organization_id.as_str()
    };
    let category = if attr.category_id.is_empty() {
        "unknown"
    } else {
        attr.category_id.as_str()
    };
    let traffic_role = if attr.traffic_role.is_empty() {
        "unknown"
    } else {
        attr.traffic_role.as_str()
    };
    let protocol_id = if attr.protocol_id.is_empty() {
        "unknown"
    } else {
        attr.protocol_id.as_str()
    };
    let application_metadata = classifier.application_metadata(application);
    let application_name = application_metadata.as_ref().map(|m| m.name.clone());
    let organization_name = classifier
        .organization_metadata(organization)
        .map(|m| m.name);
    let reason = if attr.reason.is_empty() {
        "no matching rule"
    } else {
        attr.reason.as_str()
    };
    let evidence = if attr.evidence_json.is_empty() {
        "[]"
    } else {
        attr.evidence_json.as_str()
    };
    let _ = client.map(|c| &c.mac);
    json!({
        "id": id,
        "client_ip": fact.key.client_ip.to_string(),
        "client_port": i64::from(fact.key.client_port),
        "remote_ip": fact.key.remote_ip.to_string(),
        "remote_port": i64::from(fact.key.remote_port),
        "protocol": i64::from(fact.key.protocol),
        "direction": i64::from(fact.key.direction as i32),
        "domain": attr.domain,
        "organization": organization,
        "organization_name": organization_name,
        "application": application,
        "application_name": application_name,
        "icon": icon_json(application_metadata),
        "category": category,
        "traffic_role": traffic_role,
        "protocol_id": protocol_id,
        "organization_confidence": attr.organization_confidence,
        "application_confidence": attr.application_confidence,
        "protocol_confidence": attr.protocol_confidence,
        "confidence": attr.confidence,
        "reason": reason,
        "evidence": evidence,
        "upload_bytes": to_i64(fact.upload_bytes),
        "download_bytes": to_i64(fact.download_bytes),
        "packets": to_i64(fact.packets),
        "started_at": to_i64(fact.key.started_at_ms),
        "last_seen": to_i64(fact.last_seen_at_ms),
        "ended_at": fact.ended_at_ms.map(to_i64),
        "client_id": client.map(|c| c.sqlite_id),
        "client_name": client.map_or("", |c| c.name.as_str()),
        "client_mac": client.map(|c| c.mac_text.clone()),
        "client_identity": {
            "device_type": client.and_then(|c| c.device_type.clone()),
            "model": client.and_then(|c| c.model.clone()),
            "vendor": client.and_then(|c| c.vendor.clone()),
            "os_family": client.and_then(|c| c.os_family.clone()),
        },
        "scope": flow_scope_name(fact.scope as i32),
        "path_type": flow_path_name(record.path_type),
        "nat": flow_nat_name(record.nat),
        "source_segment": record.source_segment,
        "destination_segment": record.destination_segment,
    })
}

pub(super) fn client_flow_json(
    id: &str,
    record: FlowSessionRecord<'_>,
    classifier: &crate::classifier::ClassifierHandle,
) -> Value {
    let fact = record.fact;
    let attr = record.attribution;
    // Keep the same raw application field as Flow History.
    let application = if attr.application_id.is_empty() {
        "unknown"
    } else {
        attr.application_id.as_str()
    };
    let category = if attr.category_id.is_empty() {
        "unknown"
    } else {
        attr.category_id.as_str()
    };
    let reason = if attr.reason.is_empty() {
        "no matching rule"
    } else {
        attr.reason.as_str()
    };
    let application_metadata = classifier.application_metadata(application);
    let application_name = application_metadata.as_ref().map(|m| m.name.clone());
    json!({
        "id": id,
        "client_ip": fact.key.client_ip.to_string(),
        "client_port": i64::from(fact.key.client_port),
        "remote_ip": fact.key.remote_ip.to_string(),
        "remote_port": i64::from(fact.key.remote_port),
        "protocol": i64::from(fact.key.protocol),
        "direction": i64::from(fact.key.direction as i32),
        "domain": attr.domain,
        "application": application,
        "application_name": application_name,
        "icon": icon_json(application_metadata),
        "category": category,
        "confidence": attr.confidence,
        "reason": reason,
        "upload_bytes": to_i64(fact.upload_bytes),
        "download_bytes": to_i64(fact.download_bytes),
        "packets": to_i64(fact.packets),
        "started_at": to_i64(fact.key.started_at_ms),
        "last_seen": to_i64(fact.last_seen_at_ms),
        "ended_at": fact.ended_at_ms.map(to_i64),
        "scope": flow_scope_name(fact.scope as i32),
        "path_type": flow_path_name(record.path_type),
        "nat": flow_nat_name(record.nat),
        "source_segment": record.source_segment,
        "destination_segment": record.destination_segment,
    })
}

pub(super) fn application_flow_json(
    id: &str,
    record: FlowSessionRecord<'_>,
    application_id: &str,
    application_name: &Option<String>,
    application_icon: &Value,
) -> Value {
    let fact = record.fact;
    let attr = record.attribution;
    let category = if attr.category_id.is_empty() {
        "unknown"
    } else {
        attr.category_id.as_str()
    };
    let reason = if attr.reason.is_empty() {
        "no matching rule"
    } else {
        attr.reason.as_str()
    };
    json!({
        "id": id,
        "client_ip": fact.key.client_ip.to_string(),
        "client_port": i64::from(fact.key.client_port),
        "remote_ip": fact.key.remote_ip.to_string(),
        "remote_port": i64::from(fact.key.remote_port),
        "protocol": i64::from(fact.key.protocol),
        "direction": i64::from(fact.key.direction as i32),
        "domain": attr.domain,
        "application": application_id,
        "application_name": application_name,
        "icon": application_icon,
        "category": category,
        "confidence": attr.confidence,
        "reason": reason,
        "upload_bytes": to_i64(fact.upload_bytes),
        "download_bytes": to_i64(fact.download_bytes),
        "packets": to_i64(fact.packets),
        "started_at": to_i64(fact.key.started_at_ms),
        "last_seen": to_i64(fact.last_seen_at_ms),
        "ended_at": fact.ended_at_ms.map(to_i64),
        "scope": flow_scope_name(fact.scope as i32),
        "path_type": flow_path_name(record.path_type),
        "nat": flow_nat_name(record.nat),
        "source_segment": record.source_segment,
        "destination_segment": record.destination_segment,
    })
}
