//! Stable integer ID namespaces for interned fact dimensions.

use serde::{Deserialize, Serialize};

/// Each dimension has a separate ID namespace.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DictionaryKind {
    Gateway,
    Device,
    Application,
    Category,
    Organization,
    Protocol,
    Domain,
    RemoteIp,
    Boot,
    PolicyFlow,
}
