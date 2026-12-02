//! Stable integer IDs for interned fact dimensions.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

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

/// Stable mappings for fact references. A persistent dictionary must preserve
/// ID-to-value mappings across crash recovery and make them durable before
/// acknowledging writes that reference them. IDs must never be reassigned.
pub trait Dictionary: Send + Sync {
    /// Intern the exact value in `kind`. Repeated calls return the same ID.
    /// IDs start at one. Zero is reserved, including for unidentified devices.
    fn intern(&self, kind: DictionaryKind, value: &str) -> u64;

    /// Resolve an allocated ID in `kind` to its original value.
    fn resolve(&self, kind: DictionaryKind, id: u64) -> Option<String>;

    /// Return the dictionary-wide generation. It advances for new mappings
    /// and stays unchanged for duplicate interns and reads.
    fn generation(&self) -> u64;
}

/// In-process contract and test baseline. A new instance starts empty.
/// Empty values are valid and distinct from `unknown`. Values of any length
/// are kept verbatim, including whitespace and case, with no truncation.
#[derive(Default)]
pub struct InMemoryDictionary {
    state: RwLock<DictionaryState>,
}

#[derive(Default)]
struct DictionaryState {
    generation: u64,
    entries: HashMap<DictionaryKind, Entries>,
}

#[derive(Default)]
struct Entries {
    by_value: HashMap<Arc<str>, u64>,
    by_id: Vec<Arc<str>>,
}

impl Dictionary for InMemoryDictionary {
    fn intern(&self, kind: DictionaryKind, value: &str) -> u64 {
        let mut state = self.state.write().expect("dictionary lock poisoned");
        let DictionaryState {
            generation,
            entries,
        } = &mut *state;
        let entries = entries.entry(kind).or_default();
        if let Some(&id) = entries.by_value.get(value) {
            return id;
        }

        let next_generation = generation
            .checked_add(1)
            .expect("dictionary generation exhausted");
        let id = u64::try_from(entries.by_id.len()).expect("dictionary ID exhausted") + 1;
        let value: Arc<str> = Arc::from(value);
        entries.by_value.insert(Arc::clone(&value), id);
        entries.by_id.push(value);
        *generation = next_generation;
        id
    }

    fn resolve(&self, kind: DictionaryKind, id: u64) -> Option<String> {
        let index = usize::try_from(id.checked_sub(1)?).ok()?;
        let state = self.state.read().expect("dictionary lock poisoned");
        Some(state.entries.get(&kind)?.by_id.get(index)?.to_string())
    }

    fn generation(&self) -> u64 {
        self.state
            .read()
            .expect("dictionary lock poisoned")
            .generation
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::{Dictionary, DictionaryKind, InMemoryDictionary};

    #[test]
    fn intern_is_idempotent_for_same_value() {
        let dict = InMemoryDictionary::default();
        let id = dict.intern(DictionaryKind::Application, "netqmon");
        assert_eq!(dict.intern(DictionaryKind::Application, "netqmon"), id);
    }

    #[test]
    fn intern_assigns_distinct_ids_for_distinct_values_in_one_kind() {
        let dict = InMemoryDictionary::default();
        let kinds = [
            DictionaryKind::Gateway,
            DictionaryKind::Device,
            DictionaryKind::Application,
            DictionaryKind::Category,
            DictionaryKind::Organization,
            DictionaryKind::Protocol,
            DictionaryKind::Domain,
            DictionaryKind::RemoteIp,
            DictionaryKind::Boot,
            DictionaryKind::PolicyFlow,
        ];
        for kind in kinds {
            assert_ne!(dict.intern(kind, "first"), dict.intern(kind, "second"));
        }
    }

    #[test]
    fn resolve_round_trips_original_value_in_its_namespace() {
        let dict = InMemoryDictionary::default();
        let value = " Example.TEST. ";
        let id = dict.intern(DictionaryKind::Domain, value);
        assert_ne!(id, 0);
        assert_eq!(
            dict.resolve(DictionaryKind::Domain, id).as_deref(),
            Some(value)
        );
        assert_eq!(dict.resolve(DictionaryKind::Application, id), None);
        assert_eq!(dict.resolve(DictionaryKind::Domain, 0), None);
        assert_eq!(dict.resolve(DictionaryKind::Domain, u64::MAX), None);

        let app_id = dict.intern(DictionaryKind::Application, "test-app");
        assert_eq!(
            dict.resolve(DictionaryKind::Application, app_id).as_deref(),
            Some("test-app")
        );
        assert_eq!(
            dict.resolve(DictionaryKind::Domain, id).as_deref(),
            Some(value)
        );
    }

    #[test]
    fn generation_advances_only_for_new_mappings() {
        let dict = InMemoryDictionary::default();
        assert_eq!(dict.generation(), 0);
        let domain = DictionaryKind::Domain;
        let id = dict.intern(domain, "example.test");
        assert_eq!(dict.generation(), 1);
        assert_eq!(dict.intern(domain, "example.test"), id);
        assert!(dict.resolve(domain, id).is_some());
        assert_eq!(dict.generation(), 1);
        dict.intern(domain, "another.test");
        assert_eq!(dict.generation(), 2);
        dict.intern(DictionaryKind::Application, "example.test");
        assert_eq!(dict.generation(), 3);
    }

    #[test]
    fn empty_and_long_values_are_preserved_without_truncation() {
        let dict = InMemoryDictionary::default();
        let kind = DictionaryKind::Domain;
        let empty = dict.intern(kind, "");
        assert_ne!(empty, dict.intern(kind, "unknown"));
        assert_eq!(dict.resolve(kind, empty).as_deref(), Some(""));

        let prefix = "网".repeat(32_768);
        let first = format!("{prefix}a");
        let second = format!("{prefix}b");
        let first_id = dict.intern(kind, &first);
        let second_id = dict.intern(kind, &second);
        assert_ne!(first_id, second_id);
        assert_eq!(dict.resolve(kind, first_id), Some(first));
        assert_eq!(dict.resolve(kind, second_id), Some(second));
    }

    #[test]
    fn concurrent_interns_allocate_one_id() {
        const THREADS: usize = 16;
        let dict = InMemoryDictionary::default();
        let barrier = Barrier::new(THREADS);
        let kind = DictionaryKind::Domain;

        let ids = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(THREADS);
            for _ in 0..THREADS {
                handles.push(scope.spawn(|| {
                    barrier.wait();
                    dict.intern(kind, "shared.test")
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });

        assert!(ids.iter().all(|&id| id == ids[0]));
        assert_eq!(dict.generation(), 1);
        assert_eq!(dict.resolve(kind, ids[0]).as_deref(), Some("shared.test"));
    }
}
