//! Store the agent's 32-byte PolicyFlow strings inline. A page covers 64
//! consecutive IDs, but only occupied slots have storage. Rank in the bitmap
//! maps an ID to its packed slot, so deletions never renumber durable IDs.
use std::collections::{HashMap, VecDeque};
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

    fn get(&self, bit: u64) -> Option<&[u8; 32]> {
        (self.occupied & bit != 0).then(|| &self.values[self.slot(bit)])
    }
}

fn as_str(bytes: &[u8; 32]) -> &str {
    std::str::from_utf8(bytes).expect("only complete strings enter the dictionary")
}

fn bit(id: u64) -> u64 {
    1 << (id % 64)
}

// Sequential IDs dominate both live ingest and replay. Index that run by
// offset, regardless of its starting ID. An isolated ID must never allocate
// storage for the gap. Empty leading pages retire as retention advances.
#[derive(Default)]
struct Pages {
    first: u64,
    run: VecDeque<Page>,
    sparse: HashMap<u64, Page>,
}

impl Pages {
    fn offset(&self, key: u64) -> Option<usize> {
        let offset = key.wrapping_sub(self.first);
        (offset < self.run.len() as u64).then_some(offset as usize)
    }

    fn get(&self, id: u64) -> Option<&[u8; 32]> {
        let key = id / 64;
        let page = match self.offset(key) {
            Some(index) => &self.run[index],
            None => self.sparse.get(&key)?,
        };
        page.get(bit(id))
    }

    fn entry(&mut self, key: u64) -> &mut Page {
        if let Some(index) = self.offset(key) {
            return &mut self.run[index];
        }
        if self.run.is_empty() {
            self.first = key;
        }
        if key == self.first + self.run.len() as u64 {
            self.run
                .push_back(self.sparse.remove(&key).unwrap_or_default());
            return self.run.back_mut().unwrap();
        }
        if key + 1 == self.first {
            self.first = key;
            self.run
                .push_front(self.sparse.remove(&key).unwrap_or_default());
            return self.run.front_mut().unwrap();
        }
        self.sparse.entry(key).or_default()
    }

    fn retire(&mut self, key: u64) {
        if let Some(index) = self.offset(key) {
            self.run[index] = Page::default();
            while self.run.front().is_some_and(|page| page.occupied == 0) {
                self.run.pop_front();
                self.first += 1;
            }
            while self.run.back().is_some_and(|page| page.occupied == 0) {
                self.run.pop_back();
            }
        } else {
            self.sparse.remove(&key);
        }
    }

    fn iter(&self) -> impl Iterator<Item = (u64, &Page)> {
        self.run
            .iter()
            .enumerate()
            .map(|(index, page)| (self.first + index as u64, page))
            .chain(self.sparse.iter().map(|(&key, page)| (key, page)))
    }
}

#[derive(Default)]
pub(super) struct FlowIndex {
    pages: Pages,
    slots: usize,
    hash: RandomState,
    // Only IDs are stored in the reverse index. Hash matches must always
    // compare the original bytes. Shards bound the work of a single resize.
    reverse: [HashTable<u64>; 32],
    len: usize,
}

impl FlowIndex {
    pub(super) fn get(&self, id: u64) -> Option<&str> {
        self.pages.get(id).map(as_str)
    }

    pub(super) fn id(&self, value: &str) -> Option<u64> {
        let hash = self.hash.hash_one(value.as_bytes());
        self.reverse[(hash >> 32) as usize % 32]
            .find(hash, |&id| {
                self.pages
                    .get(id)
                    .is_some_and(|bytes| bytes == value.as_bytes())
            })
            .copied()
    }

    pub(super) fn insert(&mut self, id: u64, value: &str) {
        let page = self.pages.entry(id / 64);
        let bit = bit(id);
        debug_assert_eq!(page.occupied & bit, 0);
        let old = page.values.capacity();
        page.values
            .insert(page.slot(bit), value.as_bytes().try_into().unwrap());
        page.occupied |= bit;
        self.slots += page.values.capacity() - old;
        let hash = self.hash.hash_one(value.as_bytes());
        self.reverse[(hash >> 32) as usize % 32].insert_unique(hash, id, |&other| {
            self.hash
                .hash_one(self.pages.get(other).unwrap().as_slice())
        });
        self.len += 1;
    }

    pub(super) fn remove(&mut self, id: u64) -> bool {
        let Some(value) = self.get(id) else {
            return false;
        };
        let hash = self.hash.hash_one(value.as_bytes());
        self.reverse[(hash >> 32) as usize % 32]
            .find_entry(hash, |&other| other == id)
            .expect("validated reverse entry")
            .remove();
        let page = self.pages.entry(id / 64);
        let bit = bit(id);
        page.values.remove(page.slot(bit));
        page.occupied &= !bit;
        self.len -= 1;
        let old = page.values.capacity();
        if page.occupied == 0 {
            self.slots -= old;
            self.pages.retire(id / 64);
        } else if page.values.len() <= old / 4 {
            page.values.shrink_to_fit();
            self.slots -= old - page.values.capacity();
        }
        true
    }

    pub(super) fn compact(&mut self) {
        if self.pages.run.len() <= self.pages.run.capacity() / 4 {
            self.pages.run.shrink_to_fit();
        }
        if self.pages.sparse.len() <= self.pages.sparse.capacity() / 4 {
            self.pages.sparse.shrink_to_fit();
        }
        for table in &mut self.reverse {
            if table.len() <= table.capacity() / 4 {
                table.shrink_to_fit(|&id| {
                    self.hash.hash_one(self.pages.get(id).unwrap().as_slice())
                });
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &str)> {
        self.pages.iter().flat_map(|(key, page)| {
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
            + self.pages.run.capacity() as u64 * size_of::<Page>() as u64
            + self.pages.sparse.capacity() as u64 * (size_of::<(u64, Page)>() + 1) as u64
            + self
                .reverse
                .iter()
                .map(|table| table.capacity() as u64 * 9)
                .sum::<u64>()
    }
}
