//! Connection-owned dynamic decoding table, in newest-first wire order.

use super::{FIELD_OVERHEAD, static_table::STATIC};
use std::collections::VecDeque;

#[derive(Debug)]
struct Entry {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Entry {
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + FIELD_OVERHEAD
    }
}

#[derive(Debug)]
pub(super) struct Table {
    entries: VecDeque<Entry>,
    used: usize,
    capacity: usize,
}

impl Table {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            used: 0,
            capacity,
        }
    }
    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }
    pub(super) fn used(&self) -> usize {
        self.used
    }
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.used = 0;
    }
    pub(super) fn resize(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }
    fn evict_to(&mut self, available: usize) {
        while self.used > available {
            self.used -= self.entries.pop_back().expect("nonempty used table").size();
        }
    }
    pub(super) fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let size = name
            .len()
            .checked_add(value.len())
            .and_then(|size| size.checked_add(FIELD_OVERHEAD));
        let Some(size) = size.filter(|&size| size <= self.capacity) else {
            self.clear();
            return;
        };
        self.evict_to(self.capacity - size);
        self.used += size;
        self.entries.push_front(Entry { name, value });
    }
    pub(super) fn get(&self, index: u64) -> Option<(&[u8], &[u8])> {
        let index = usize::try_from(index).ok()?.checked_sub(1)?;
        if let Some(&(name, value)) = STATIC.get(index) {
            return Some((name, value));
        }
        self.entries
            .get(index.checked_sub(STATIC.len())?)
            .map(|entry| (entry.name.as_slice(), entry.value.as_slice()))
    }
}
