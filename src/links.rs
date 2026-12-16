use std::collections::{HashMap, HashSet};
use std::sync::Arc;

type Key = (u64, u64);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    key: Key,
    bytes: u64,
    total: u32,
    here: u32,
}

impl Link {
    pub fn new(dev: u64, ino: u64, bytes: u64, total: u64) -> Self {
        Self {
            key: (ino, dev),
            bytes,
            total: u32::try_from(total).unwrap_or(u32::MAX),
            here: 1,
        }
    }

    fn shared(&self) -> bool {
        self.here < self.total
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LinkBatch {
    pub entries: Vec<Link>,
    pub repeated: bool,
}

impl LinkBatch {
    pub fn extend(&mut self, other: Self) {
        if self.entries.is_empty() {
            *self = other;
        } else {
            self.repeated |= other.repeated;
            self.entries.extend(other.entries);
        }
    }

    pub fn join(mut batches: Vec<Self>) -> Self {
        let Some(mut links) = batches.pop() else {
            return Self::default();
        };
        let remaining = batches.iter().map(|batch| batch.entries.len()).sum();
        links.entries.reserve_exact(remaining);
        for batch in batches {
            links.repeated |= batch.repeated;
            links.entries.extend(batch.entries);
        }
        links
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Selection {
    pub size: u64,
    pub shared: u64,
}

impl Selection {
    pub fn reclaimable(self) -> u64 {
        self.size.saturating_sub(self.shared)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SharedLinks {
    links: Option<Arc<Vec<Link>>>,
    bytes: u64,
}

impl SharedLinks {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(crate) fn entries(&self) -> &[Link] {
        self.links.as_deref().map_or(&[], Vec::as_slice)
    }

    pub(crate) fn duplicate_bytes(&self, counted: &mut HashSet<Key>) -> u64 {
        self.entries()
            .iter()
            .filter(|link| !counted.insert(link.key))
            .map(|link| link.bytes)
            .sum()
    }

    pub(crate) fn count_removed(&self, removed: &mut HashMap<Key, u32>) {
        for link in self.entries() {
            *removed.entry(link.key).or_default() += link.here;
        }
    }

    pub(crate) fn unlink(&mut self, removed: &HashMap<Key, u32>) {
        let Some(links) = &mut self.links else { return };
        Arc::make_mut(links).retain_mut(|link| {
            if let Some(&count) = removed.get(&link.key) {
                link.total = link.total.saturating_sub(count);
                if !link.shared() {
                    self.bytes -= link.bytes;
                    return false;
                }
            }
            true
        });
    }

    pub(crate) fn remove(&mut self, removed: &[Link], size: &mut u64) {
        if removed.is_empty() {
            return;
        }
        let mut counts = HashMap::new();
        for link in removed {
            let entry = counts.entry(link.key).or_insert(Link { here: 0, ..*link });
            entry.here += link.here;
        }
        let links = Arc::make_mut(self.links.get_or_insert_with(Default::default));
        links.retain_mut(|link| {
            if let Some(removed) = counts.remove(&link.key) {
                link.here = link.here.saturating_sub(removed.here);
                if link.here == 0 {
                    *size = size.saturating_sub(link.bytes);
                    return false;
                }
            }
            true
        });
        for mut link in counts.into_values() {
            link.here = link.total.saturating_sub(link.here);
            if link.here == 0 {
                *size = size.saturating_sub(link.bytes);
            } else {
                links.push(link);
            }
        }
        self.bytes = links.iter().map(|link| link.bytes).sum();
    }

    pub(crate) fn combine(
        batch: LinkBatch,
        children: impl Iterator<Item = Self>,
        size: &mut u64,
    ) -> Self {
        let LinkBatch {
            entries: mut links,
            repeated,
        } = batch;
        let mut children = children.filter(|child| child.bytes != 0);
        let direct = links.len();
        if direct == 0 {
            let Some(first) = children.next() else {
                return Self::default();
            };
            let Some(second) = children.next() else {
                *size = size.saturating_add(first.bytes);
                return first;
            };
            links.reserve(first.entries().len() + second.entries().len());
            links.extend_from_slice(first.entries());
            links.extend_from_slice(second.entries());
        }
        for child in children {
            links.extend_from_slice(child.entries());
        }
        if repeated || links.len() > direct {
            links.sort_unstable_by_key(|link| link.key);
            links.dedup_by(|next, first| {
                if next.key != first.key {
                    return false;
                }
                first.here += next.here;
                true
            });
        }
        let mut bytes = 0;
        links.retain(|link| {
            *size = size.saturating_add(link.bytes);
            if link.shared() {
                bytes += link.bytes;
            }
            link.shared()
        });
        if links.len() <= links.capacity() / 2 {
            links.shrink_to_fit();
        }
        Self {
            links: (!links.is_empty()).then(|| Arc::new(links)),
            bytes,
        }
    }
}
