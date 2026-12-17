//! Store the agent's 32-byte PolicyFlow strings inline. A page covers 64
//! consecutive IDs, but only occupied slots have storage. Rank in the bitmap
//! maps an ID to its packed slot, so deletions never renumber durable IDs.
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

use hashbrown::HashTable;

#[derive(Default)]
struct Page {
    occupied: u64,
    values: Vec<[u8; 32]>,
}

impl Page {
    fn slot(&self, bit: u64) -> usize {
        (self.occupied & (bit - 1)).count_ones() as usize
    }

    fn get(&self, bit: u64) -> Option<&str> {
        (self.occupied & bit != 0).then(|| as_str(&self.values[self.slot(bit)]))
    }
}

fn as_str(bytes: &[u8; 32]) -> &str {
    std::str::from_utf8(bytes).expect("only complete strings enter the dictionary")
}

fn bit(id: u64) -> u64 {
    1 << (id % 64)
}

#[derive(Default)]
pub(super) struct FlowIndex {
    pages: HashMap<u64, Page>,
    slots: usize,
    hash: RandomState,
    // Only IDs are stored in the reverse index. Hash matches must always
    // compare the original bytes. Shards bound the work of a single resize.
    reverse: [HashTable<u64>; 32],
    len: usize,
}

fn lookup(pages: &HashMap<u64, Page>, id: u64) -> Option<&str> {
    pages.get(&(id / 64))?.get(bit(id))
}

impl FlowIndex {
    pub(super) fn get(&self, id: u64) -> Option<&str> {
        lookup(&self.pages, id)
    }

    pub(super) fn id(&self, value: &str) -> Option<u64> {
        let hash = self.hash.hash_one(value);
        self.reverse[(hash >> 32) as usize % 32]
            .find(hash, |&id| self.get(id) == Some(value))
            .copied()
    }

    pub(super) fn insert(&mut self, id: u64, value: &str) {
        let page = self.pages.entry(id / 64).or_default();
        let bit = bit(id);
        debug_assert_eq!(page.occupied & bit, 0);
        let old = page.values.capacity();
        page.values
            .insert(page.slot(bit), value.as_bytes().try_into().unwrap());
        page.occupied |= bit;
        self.slots += page.values.capacity() - old;
        let hash = self.hash.hash_one(value);
        self.reverse[(hash >> 32) as usize % 32].insert_unique(hash, id, |&other| {
            self.hash.hash_one(lookup(&self.pages, other).unwrap())
        });
        self.len += 1;
    }

    pub(super) fn remove(&mut self, id: u64) -> bool {
        let Some(value) = self.get(id) else {
            return false;
        };
        let hash = self.hash.hash_one(value);
        self.reverse[(hash >> 32) as usize % 32]
            .find_entry(hash, |&other| other == id)
            .expect("validated reverse entry")
            .remove();
        let page = self.pages.get_mut(&(id / 64)).unwrap();
        let bit = bit(id);
        page.values.remove(page.slot(bit));
        page.occupied &= !bit;
        self.len -= 1;
        let old = page.values.capacity();
        if page.occupied == 0 {
            self.slots -= old;
            self.pages.remove(&(id / 64));
        } else if page.values.len() <= old / 4 {
            page.values.shrink_to_fit();
            self.slots -= old - page.values.capacity();
        }
        true
    }

    pub(super) fn compact(&mut self) {
        if self.pages.len() <= self.pages.capacity() / 4 {
            self.pages.shrink_to_fit();
        }
        for table in &mut self.reverse {
            if table.len() <= table.capacity() / 4 {
                table.shrink_to_fit(|&id| self.hash.hash_one(lookup(&self.pages, id).unwrap()));
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &str)> {
        self.pages.iter().flat_map(|(&key, page)| {
            let mut bits = page.occupied;
            page.values.iter().map(move |value| {
                let id = key * 64 + u64::from(bits.trailing_zeros());
                bits &= bits - 1;
                (id, as_str(value))
            })
        })
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn estimated_bytes(&self) -> u64 {
        self.slots as u64 * 32
            + self.pages.capacity() as u64 * (size_of::<(u64, Page)>() + 1) as u64
            + self
                .reverse
                .iter()
                .map(|table| table.capacity() as u64 * 9)
                .sum::<u64>()
    }
}
