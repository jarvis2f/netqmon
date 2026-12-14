#[cfg(feature = "qos-client-priority")]
use crate::flow::FlowKey;

#[cfg(feature = "qos-client-priority")]
use super::flow_alias::AliasDirection;

#[cfg(feature = "qos-client-priority")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShapeClassLookup {
    ClassId(u32),
    DirectionNotLimited,
    Unresolved,
}

#[cfg(feature = "qos-client-priority")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShapeTagGap {
    DirectionUnknown,
    ClassUnresolved,
}

#[cfg(feature = "qos-client-priority")]
#[derive(Debug, Default)]
pub(super) struct ShapeTags {
    pub(super) tags: Vec<(FlowKey, u32)>,
    pub(super) unresolved: Vec<ShapeTagGap>,
}

#[cfg(feature = "qos-client-priority")]
pub(super) fn select_priority_shape_tags(
    aliases: &[FlowKey],
    mut direction: impl FnMut(&FlowKey) -> Option<AliasDirection>,
    mut classid: impl FnMut(&FlowKey, bool) -> ShapeClassLookup,
) -> ShapeTags {
    let mut selection = ShapeTags::default();
    for alias in aliases {
        let Some(direction) = direction(alias) else {
            selection.unresolved.push(ShapeTagGap::DirectionUnknown);
            continue;
        };
        let upload = match (direction, alias.hook) {
            (AliasDirection::Upload, 1) => true,
            (AliasDirection::Download, 2) => false,
            _ => continue,
        };
        match classid(alias, upload) {
            ShapeClassLookup::ClassId(classid) => selection.tags.push((alias.clone(), classid)),
            ShapeClassLookup::DirectionNotLimited => {}
            ShapeClassLookup::Unresolved => selection.unresolved.push(ShapeTagGap::ClassUnresolved),
        }
    }
    selection.tags.sort_by_key(|(alias, _)| {
        (
            alias.hook,
            alias.ifindex,
            alias.ip_version,
            alias.protocol,
            alias.source_address,
            alias.destination_address,
            alias.source_port,
            alias.destination_port,
        )
    });
    selection
}

#[allow(clippy::struct_excessive_bools)]
pub(super) struct ShapeTagRejection {
    pub(super) controlled_hook: bool,
    pub(super) client_mac_present: bool,
    pub(super) flow_direction_known: bool,
    pub(super) direction_unknown: bool,
    pub(super) tuple_unverified: bool,
}

impl ShapeTagRejection {
    pub(super) fn reason(self) -> &'static str {
        if !self.controlled_hook {
            "traffic_not_on_controlled_hook"
        } else if !self.client_mac_present {
            "flow_identity_or_alias_mismatch"
        } else if self.direction_unknown {
            "alias_direction_unknown"
        } else if self.tuple_unverified {
            "alias_tuple_unverified"
        } else if !self.flow_direction_known {
            "flow_identity_or_alias_mismatch"
        } else {
            "application_class_unresolved"
        }
    }
}

#[cfg(all(feature = "qos-client-priority", target_os = "linux"))]
pub(super) fn priority_application_shape_tags(
    runtime: &crate::linux::qos_priority_runtime::PriorityRuntime,
    aliases: &[FlowKey],
    client_mac: &str,
    policy_ids: &[String],
    direction: &impl Fn(&FlowKey) -> Option<AliasDirection>,
) -> ShapeTags {
    select_priority_shape_tags(
        aliases,
        |alias| direction(alias),
        |alias, upload| runtime.application_classid(policy_ids, client_mac, upload, alias.ifindex),
    )
}

#[cfg(all(test, feature = "qos-client-priority"))]
mod tests {
    use super::*;

    fn flow_key(hook: u8, ifindex: u32) -> FlowKey {
        FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook,
            ifindex,
            source_address: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination_address: [198, 51, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 50_000,
            destination_port: 443,
        }
    }

    #[test]
    fn undirected_alias_does_not_block_other_valid_tags() {
        let lan = flow_key(1, 1);
        let mut undirected = flow_key(1, 9);
        undirected.source_port += 1;
        let aliases = [undirected.clone(), lan.clone()];
        let selection = select_priority_shape_tags(
            &aliases,
            |alias| {
                if alias == &lan {
                    Some(AliasDirection::Upload)
                } else {
                    None
                }
            },
            |_, upload| ShapeClassLookup::ClassId(if upload { 52 } else { 51 }),
        );
        assert_eq!(selection.tags, vec![(lan, 52)]);
        assert_eq!(selection.unresolved, vec![ShapeTagGap::DirectionUnknown]);
    }

    #[test]
    fn alias_observation_order_does_not_change_installed_tags() {
        let upload_lan = flow_key(1, 1);
        let download_lan = flow_key(2, 2);
        let upload_wan = flow_key(2, 3);
        let aliases = [upload_lan.clone(), download_lan.clone(), upload_wan.clone()];
        let select = |order: &[usize]| {
            let ordered = order
                .iter()
                .map(|index| aliases[*index].clone())
                .collect::<Vec<_>>();
            select_priority_shape_tags(
                &ordered,
                |alias| match alias {
                    alias if alias == &upload_lan || alias == &upload_wan => {
                        Some(AliasDirection::Upload)
                    }
                    alias if alias == &download_lan => Some(AliasDirection::Download),
                    _ => None,
                },
                |_, upload| ShapeClassLookup::ClassId(if upload { 52 } else { 51 }),
            )
        };
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let selection = select(&order);
            assert_eq!(
                selection.tags,
                vec![(upload_lan.clone(), 52), (download_lan.clone(), 51)]
            );
            assert!(selection.unresolved.is_empty());
        }
    }

    #[test]
    fn upload_lan_uses_upload_class_download_lan_uses_download_class_and_wan_upload_is_skipped() {
        let upload_lan = flow_key(1, 1);
        let download_lan = flow_key(2, 2);
        let upload_wan = flow_key(2, 3);
        let unshaped = flow_key(1, 4);
        let aliases = [
            upload_lan.clone(),
            download_lan.clone(),
            upload_wan,
            unshaped.clone(),
        ];
        let selection = select_priority_shape_tags(
            &aliases,
            |alias| {
                if alias == &upload_lan {
                    Some(AliasDirection::Upload)
                } else if alias == &download_lan {
                    Some(AliasDirection::Download)
                } else if alias == &unshaped {
                    Some(AliasDirection::Unshaped)
                } else {
                    Some(AliasDirection::Upload)
                }
            },
            |_, upload| ShapeClassLookup::ClassId(if upload { 52 } else { 51 }),
        );
        assert_eq!(selection.tags, vec![(upload_lan, 52), (download_lan, 51)]);
        assert!(selection.unresolved.is_empty());
    }

    #[test]
    fn unidirectional_limit_does_not_mark_unlimited_direction_as_unresolved() {
        let upload_lan = flow_key(1, 1);
        let download_lan = flow_key(2, 1);
        let aliases = [upload_lan.clone(), download_lan.clone()];

        let download_only = select_priority_shape_tags(
            &aliases,
            |alias| {
                if alias == &upload_lan {
                    Some(AliasDirection::Upload)
                } else {
                    Some(AliasDirection::Download)
                }
            },
            |_, upload| {
                if upload {
                    ShapeClassLookup::DirectionNotLimited
                } else {
                    ShapeClassLookup::ClassId(51)
                }
            },
        );
        assert_eq!(download_only.tags, vec![(download_lan.clone(), 51)]);
        assert!(download_only.unresolved.is_empty());

        let upload_only = select_priority_shape_tags(
            &aliases,
            |alias| {
                if alias == &upload_lan {
                    Some(AliasDirection::Upload)
                } else {
                    Some(AliasDirection::Download)
                }
            },
            |_, upload| {
                if upload {
                    ShapeClassLookup::ClassId(52)
                } else {
                    ShapeClassLookup::DirectionNotLimited
                }
            },
        );
        assert_eq!(upload_only.tags, vec![(upload_lan.clone(), 52)]);
        assert!(upload_only.unresolved.is_empty());

        // When only the unlimited direction's alias is known, no tag is installed.
        let missing_limited_direction = select_priority_shape_tags(
            &[upload_lan],
            |_| Some(AliasDirection::Upload),
            |_, upload| {
                if upload {
                    ShapeClassLookup::DirectionNotLimited
                } else {
                    ShapeClassLookup::ClassId(51)
                }
            },
        );
        assert!(missing_limited_direction.tags.is_empty());
        assert!(missing_limited_direction.unresolved.is_empty());
    }

    #[test]
    fn known_direction_without_application_class_reports_application_class_unresolved() {
        let lan = flow_key(1, 1);
        let selection = select_priority_shape_tags(
            &[lan.clone()],
            |_| Some(AliasDirection::Upload),
            |_, _| ShapeClassLookup::Unresolved,
        );
        assert!(selection.tags.is_empty());
        assert_eq!(selection.unresolved, vec![ShapeTagGap::ClassUnresolved]);
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: true,
                client_mac_present: true,
                flow_direction_known: true,
                direction_unknown: false,
                tuple_unverified: false,
            }
            .reason(),
            "application_class_unresolved"
        );

        let unshaped = select_priority_shape_tags(
            &[lan],
            |_| Some(AliasDirection::Unshaped),
            |_, _| ShapeClassLookup::Unresolved,
        );
        assert!(unshaped.tags.is_empty());
        assert!(unshaped.unresolved.is_empty());
    }

    #[test]
    fn rejection_reasons_keep_hook_and_identity_precedence() {
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: false,
                client_mac_present: true,
                flow_direction_known: true,
                direction_unknown: true,
                tuple_unverified: false,
            }
            .reason(),
            "traffic_not_on_controlled_hook"
        );
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: true,
                client_mac_present: false,
                flow_direction_known: true,
                direction_unknown: true,
                tuple_unverified: false,
            }
            .reason(),
            "flow_identity_or_alias_mismatch"
        );
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: true,
                client_mac_present: true,
                flow_direction_known: true,
                direction_unknown: true,
                tuple_unverified: false,
            }
            .reason(),
            "alias_direction_unknown"
        );
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: true,
                client_mac_present: true,
                flow_direction_known: false,
                direction_unknown: false,
                tuple_unverified: false,
            }
            .reason(),
            "flow_identity_or_alias_mismatch"
        );
        assert_eq!(
            ShapeTagRejection {
                controlled_hook: true,
                client_mac_present: true,
                flow_direction_known: true,
                direction_unknown: false,
                tuple_unverified: true,
            }
            .reason(),
            "alias_tuple_unverified"
        );
    }
}
