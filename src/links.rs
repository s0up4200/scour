use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

pub(crate) type Key = (u64, u64);

const MULTI_HERE: u32 = 1 << 31;
const ID_MASK: u32 = !MULTI_HERE;

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
type FxHashSet<K> = HashSet<K, BuildHasherDefault<FxHasher>>;

#[derive(Clone, Copy, Debug)]
pub(crate) struct RemovedLink {
    pub key: Key,
    pub bytes: u64,
    pub total: u32,
    pub here: u32,
}

#[derive(Clone, Debug)]
enum LinkKeys {
    SingleDev { dev: u64, inos: Box<[u64]> },
    MultiDev(Box<[Key]>),
}

impl LinkKeys {
    #[inline]
    fn get(&self, id: usize) -> Key {
        match self {
            Self::SingleDev { dev, inos } => (inos[id], *dev),
            Self::MultiDev(keys) => keys[id],
        }
    }
}

#[derive(Clone, Debug)]
struct LinkBase {
    bytes: Box<[u64]>,
    total: Box<[u32]>,
    keys: LinkKeys,
}

#[derive(Clone, Debug)]
pub(crate) struct LinkTable {
    base: Arc<LinkBase>,
    overrides: Option<Arc<FxHashMap<u32, u32>>>,
}

impl Default for LinkTable {
    fn default() -> Self {
        Self {
            base: Arc::new(LinkBase {
                bytes: Box::new([]),
                total: Box::new([]),
                keys: LinkKeys::MultiDev(Box::new([])),
            }),
            overrides: None,
        }
    }
}

impl LinkTable {
    pub(crate) fn single_dev(dev: u64, inos: Vec<u64>, bytes: Vec<u64>, total: Vec<u32>) -> Self {
        debug_assert_eq!(inos.len(), bytes.len());
        debug_assert_eq!(bytes.len(), total.len());
        Self {
            base: Arc::new(LinkBase {
                bytes: bytes.into_boxed_slice(),
                total: total.into_boxed_slice(),
                keys: LinkKeys::SingleDev {
                    dev,
                    inos: inos.into_boxed_slice(),
                },
            }),
            overrides: None,
        }
    }

    pub(crate) fn multi_dev(keys: Vec<Key>, bytes: Vec<u64>, total: Vec<u32>) -> Self {
        debug_assert_eq!(keys.len(), bytes.len());
        debug_assert_eq!(bytes.len(), total.len());
        Self {
            base: Arc::new(LinkBase {
                bytes: bytes.into_boxed_slice(),
                total: total.into_boxed_slice(),
                keys: LinkKeys::MultiDev(keys.into_boxed_slice()),
            }),
            overrides: None,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.base.bytes.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.base.bytes.is_empty()
    }

    #[inline]
    pub(crate) fn bytes(&self, id: u32) -> u64 {
        self.base.bytes[id as usize]
    }

    #[inline]
    pub(crate) fn total(&self, id: u32) -> u32 {
        if let Some(ov) = &self.overrides
            && let Some(&t) = ov.get(&id)
        {
            return t;
        }
        self.base.total[id as usize]
    }

    #[inline]
    pub(crate) fn base_total(&self, id: u32) -> u32 {
        self.base.total[id as usize]
    }

    #[inline]
    pub(crate) fn key(&self, id: u32) -> Key {
        self.base.keys.get(id as usize)
    }

    fn with_unlinked(&self, removed: &FxHashMap<Key, u32>) -> Self {
        let mut ov = self
            .overrides
            .as_deref()
            .cloned()
            .unwrap_or_default();
        for i in 0..self.len() {
            if let Some(&count) = removed.get(&self.base.keys.get(i)) {
                let id = i as u32;
                let cur = ov.get(&id).copied().unwrap_or(self.base.total[i]);
                ov.insert(id, cur.saturating_sub(count));
            }
        }
        Self {
            base: Arc::clone(&self.base),
            overrides: (!ov.is_empty()).then(|| Arc::new(ov)),
        }
    }
}

pub(crate) const ENTRY_CHUNK: usize = 64;
const SIZE_MAX_INLINE: u64 = (1u64 << 48) - 1;
const MTIME_MIN_INLINE: i64 = -(1i64 << 47);
const MTIME_MAX_INLINE: i64 = (1i64 << 47) - 1;
const STAT_MULTI_BIT: u32 = 1 << 31;
const STAT_OVERFLOW_BIT: u32 = 1 << 30;
const STAT_NLINK_MASK: u32 = (1 << 30) - 1;

#[derive(Clone, Copy)]
pub(crate) struct CompactStat {
    a: u64,
    b: u32,
    nlink_flags: u32,
}

impl CompactStat {
    pub(crate) const ZERO: Self = Self {
        a: 0,
        b: 0,
        nlink_flags: 0,
    };

    #[inline]
    pub(crate) fn is_multi(self) -> bool {
        self.nlink_flags & STAT_MULTI_BIT != 0
    }

    #[inline]
    pub(crate) fn mark_multi(&mut self) {
        self.nlink_flags |= STAT_MULTI_BIT;
    }
}

struct StatChunk([CompactStat; ENTRY_CHUNK]);

#[derive(Default)]
pub(crate) struct ShardEntries {
    #[allow(clippy::vec_box)]
    chunks: Vec<Box<StatChunk>>,
    len: usize,
    overflow: Vec<(u64, i64, u32)>,
}

impl ShardEntries {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn push(&mut self, size: u64, mtime: i64, nlink: u64) -> u32 {
        let idx = self.len;
        let slot = idx % ENTRY_CHUNK;
        if slot == 0 {
            self.chunks
                .push(Box::new(StatChunk([CompactStat::ZERO; ENTRY_CHUNK])));
        }
        let stat = if size <= SIZE_MAX_INLINE
            && (MTIME_MIN_INLINE..=MTIME_MAX_INLINE).contains(&mtime)
            && nlink <= STAT_NLINK_MASK as u64
        {
            let m = (mtime as u64) & SIZE_MAX_INLINE;
            CompactStat {
                a: size | (m << 48),
                b: (m >> 16) as u32,
                nlink_flags: nlink as u32,
            }
        } else {
            let ov_idx = self.overflow.len() as u64;
            self.overflow
                .push((size, mtime, u32::try_from(nlink).unwrap_or(u32::MAX)));
            CompactStat {
                a: ov_idx,
                b: 0,
                nlink_flags: STAT_OVERFLOW_BIT,
            }
        };
        self.chunks[idx / ENTRY_CHUNK].0[slot] = stat;
        self.len += 1;
        idx as u32
    }

    #[inline]
    pub(crate) fn mark_multi(&mut self, idx: u32) {
        let i = idx as usize;
        self.chunks[i / ENTRY_CHUNK].0[i % ENTRY_CHUNK].mark_multi();
    }

    #[inline]
    pub(crate) fn get(&self, idx: u32) -> (u64, i64, u32, bool) {
        let i = idx as usize;
        let s = self.chunks[i / ENTRY_CHUNK].0[i % ENTRY_CHUNK];
        let multi = s.is_multi();
        if s.nlink_flags & STAT_OVERFLOW_BIT == 0 {
            let size = s.a & SIZE_MAX_INLINE;
            let m_u48 = (s.a >> 48) | ((s.b as u64) << 16);
            let mtime = ((m_u48 << 16) as i64) >> 16;
            let nlink = s.nlink_flags & STAT_NLINK_MASK;
            (size, mtime, nlink, multi)
        } else {
            let (size, mtime, nlink) = self.overflow[s.a as usize];
            (size, mtime, nlink, multi)
        }
    }

    #[inline]
    pub(crate) fn size_of(&self, idx: usize) -> Option<u64> {
        if idx >= self.len {
            return None;
        }
        let s = self.chunks[idx / ENTRY_CHUNK].0[idx % ENTRY_CHUNK];
        if s.nlink_flags & STAT_OVERFLOW_BIT == 0 {
            Some(s.a & SIZE_MAX_INLINE)
        } else {
            Some(self.overflow[s.a as usize].0)
        }
    }
}

enum WalkMapping {
    Empty,
    AllExternal(Vec<ShardEntries>),
    Remapped {
        offsets: Box<[usize]>,
        remap: Vec<u32>,
        single_sizes: Vec<u64>,
    },
}

pub(crate) struct WalkLinks {
    pub(crate) table: Arc<LinkTable>,
    mapping: WalkMapping,
}

impl Default for WalkLinks {
    fn default() -> Self {
        Self {
            table: Arc::new(LinkTable::default()),
            mapping: WalkMapping::Empty,
        }
    }
}

impl WalkLinks {
    pub(crate) fn all_external(shards: Vec<ShardEntries>) -> Self {
        Self {
            table: Arc::new(LinkTable::default()),
            mapping: WalkMapping::AllExternal(shards),
        }
    }

    pub(crate) fn remapped(
        table: LinkTable,
        offsets: Vec<usize>,
        remap: Vec<u32>,
        single_sizes: Vec<u64>,
    ) -> Self {
        Self {
            table: Arc::new(table),
            mapping: WalkMapping::Remapped {
                offsets: offsets.into_boxed_slice(),
                remap,
                single_sizes,
            },
        }
    }

    #[inline]
    pub(crate) fn resolve(&self, raw_id: u32) -> Option<ResolvedLink> {
        let shard = (raw_id >> 24) as usize;
        let local = (raw_id & 0x00FF_FFFF) as usize;
        match &self.mapping {
            WalkMapping::Empty => None,
            WalkMapping::AllExternal(shards) => {
                let size = shards.get(shard)?.size_of(local)?;
                (size > 0).then_some(ResolvedLink::External(size))
            }
            WalkMapping::Remapped {
                offsets,
                remap,
                single_sizes,
            } => {
                let start = *offsets.get(shard)?;
                let end = *offsets.get(shard + 1)?;
                if local >= end - start {
                    return None;
                }
                let code = remap[start + local];
                if code == u32::MAX {
                    return None;
                }
                if code & MULTI_HERE == 0 {
                    Some(ResolvedLink::Table(code))
                } else {
                    let idx = (code & ID_MASK) as usize;
                    Some(ResolvedLink::External(single_sizes[idx]))
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ResolvedLink {
    Table(u32),
    External(u64),
}

#[derive(Clone, Debug)]
struct BoxedIds(Vec<u32>);

#[derive(Clone, Debug, Default)]
pub(crate) struct LinkBatch {
    entries: Option<Box<BoxedIds>>,
}

impl LinkBatch {
    #[inline]
    pub(crate) fn from_vec(ids: Vec<u32>) -> Self {
        if ids.is_empty() {
            Self { entries: None }
        } else {
            Self {
                entries: Some(Box::new(BoxedIds(ids))),
            }
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, raw_id: u32) {
        self.entries
            .get_or_insert_with(|| Box::new(BoxedIds(Vec::new())))
            .0
            .push(raw_id);
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.as_ref().is_none_or(|v| v.0.is_empty())
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u32] {
        self.entries.as_deref().map_or(&[], |v| v.0.as_slice())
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

#[inline]
fn push_packed(buf: &mut Vec<u32>, id: u32, here: u32) {
    debug_assert!(id < MULTI_HERE);
    if here == 1 {
        buf.push(id);
    } else {
        buf.push(id | MULTI_HERE);
        buf.push(here);
    }
}

struct PackedIter<'a> {
    slice: &'a [u32],
    pos: usize,
}

impl<'a> PackedIter<'a> {
    #[inline]
    fn new(slice: &'a [u32]) -> Self {
        Self { slice, pos: 0 }
    }
}

impl Iterator for PackedIter<'_> {
    type Item = (u32, u32);

    #[inline]
    fn next(&mut self) -> Option<(u32, u32)> {
        let word = *self.slice.get(self.pos)?;
        if word & MULTI_HERE == 0 {
            self.pos += 1;
            Some((word, 1))
        } else {
            let here = self.slice[self.pos + 1];
            self.pos += 2;
            Some((word & ID_MASK, here))
        }
    }
}

#[derive(Clone, Debug)]
struct ResurfacedLinks(Vec<RemovedLink>);

#[derive(Clone, Debug)]
struct SharedData {
    table: Arc<LinkTable>,
    ext_bytes: u64,
    entries: Box<[u32]>,
    extra: Option<Box<ResurfacedLinks>>,
}

impl SharedData {
    #[inline]
    fn extra_slice(&self) -> &[RemovedLink] {
        self.extra.as_deref().map_or(&[], |e| e.0.as_slice())
    }
}

#[derive(Clone, Debug, Default)]
pub struct SharedLinks {
    data: Option<Arc<SharedData>>,
    bytes: u64,
}

impl SharedLinks {
    #[inline]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    #[inline]
    pub(crate) fn external_only(bytes: u64) -> Self {
        Self { data: None, bytes }
    }

    #[inline]
    pub(crate) fn ext_bytes(&self) -> u64 {
        match &self.data {
            Some(d) => d.ext_bytes,
            None => self.bytes,
        }
    }

    #[inline]
    pub(crate) fn has_entries(&self) -> bool {
        self.data.is_some()
    }

    pub(crate) fn collect_keys(&self, out: &mut HashSet<Key>) {
        let Some(d) = &self.data else { return };
        for (id, _) in PackedIter::new(&d.entries) {
            out.insert(d.table.key(id));
        }
        for link in d.extra_slice() {
            out.insert(link.key);
        }
    }

    pub(crate) fn count_keys(&self, counts: &mut HashMap<Key, u32>) {
        let Some(d) = &self.data else { return };
        for (id, here) in PackedIter::new(&d.entries) {
            *counts.entry(d.table.key(id)).or_default() += here;
        }
        for link in d.extra_slice() {
            *counts.entry(link.key).or_default() += link.here;
        }
    }

    /// Collapse entries that are not shared anywhere inside the tree into `ext_bytes`.
    pub(crate) fn collapse_external(
        &mut self,
        fresh_counts: &HashMap<Key, u32>,
        existing_keys: &HashSet<Key>,
    ) {
        let Some(d) = &self.data else { return };
        let mut any_collapsed = false;
        for (id, _) in PackedIter::new(&d.entries) {
            let key = d.table.key(id);
            if fresh_counts.get(&key).copied().unwrap_or(0) <= 1 && !existing_keys.contains(&key) {
                any_collapsed = true;
                break;
            }
        }
        if !any_collapsed {
            return;
        }
        let mut packed = Vec::with_capacity(d.entries.len());
        let mut ext_bytes = d.ext_bytes;
        for (id, here) in PackedIter::new(&d.entries) {
            let key = d.table.key(id);
            if fresh_counts.get(&key).copied().unwrap_or(0) <= 1 && !existing_keys.contains(&key) {
                ext_bytes = ext_bytes.saturating_add(d.table.bytes(id));
            } else {
                push_packed(&mut packed, id, here);
            }
        }
        if packed.is_empty() && d.extra.is_none() {
            self.data = None;
        } else {
            self.data = Some(Arc::new(SharedData {
                table: Arc::clone(&d.table),
                ext_bytes,
                entries: packed.into_boxed_slice(),
                extra: d.extra.clone(),
            }));
        }
    }

    pub(crate) fn collect_removed(&self, removed: &mut Vec<RemovedLink>) {
        let Some(d) = &self.data else { return };
        for (id, here) in PackedIter::new(&d.entries) {
            removed.push(RemovedLink {
                key: d.table.key(id),
                bytes: d.table.bytes(id),
                total: d.table.total(id),
                here,
            });
        }
        removed.extend_from_slice(d.extra_slice());
    }

    pub(crate) fn count_removed(&self, removed: &mut HashMap<Key, u32>) {
        let Some(d) = &self.data else { return };
        for (id, here) in PackedIter::new(&d.entries) {
            *removed.entry(d.table.key(id)).or_default() += here;
        }
        for link in d.extra_slice() {
            *removed.entry(link.key).or_default() += link.here;
        }
    }

    pub(crate) fn remove_external(&mut self, ext: u64, size: &mut u64) {
        if ext == 0 {
            return;
        }
        *size = size.saturating_sub(ext);
        self.bytes = self.bytes.saturating_sub(ext);
        if let Some(d) = &mut self.data {
            let data = Arc::make_mut(d);
            data.ext_bytes = data.ext_bytes.saturating_sub(ext);
        }
    }

    pub(crate) fn remove(&mut self, removed: &[RemovedLink], size: &mut u64) {
        if removed.is_empty() {
            return;
        }
        let mut counts: FxHashMap<Key, RemovedLink> = FxHashMap::default();
        for link in removed {
            let entry = counts
                .entry(link.key)
                .or_insert(RemovedLink { here: 0, ..*link });
            entry.here += link.here;
        }

        let ext_bytes = self.ext_bytes();
        let mut packed = Vec::new();
        let mut extra = Vec::new();
        let mut list_bytes = 0u64;
        let base_table = self.data.as_ref().map(|d| Arc::clone(&d.table));

        if let Some(d) = &self.data {
            packed.reserve(d.entries.len());
            for (id, mut here) in PackedIter::new(&d.entries) {
                let key = d.table.key(id);
                if let Some(rem) = counts.remove(&key) {
                    here = here.saturating_sub(rem.here);
                    if here == 0 {
                        *size = size.saturating_sub(d.table.bytes(id));
                        continue;
                    }
                }
                list_bytes = list_bytes.saturating_add(d.table.bytes(id));
                push_packed(&mut packed, id, here);
            }
            for &(mut link) in d.extra_slice() {
                if let Some(rem) = counts.remove(&link.key) {
                    link.here = link.here.saturating_sub(rem.here);
                    if link.here == 0 {
                        *size = size.saturating_sub(link.bytes);
                        continue;
                    }
                }
                list_bytes = list_bytes.saturating_add(link.bytes);
                extra.push(link);
            }
        }

        for mut link in counts.into_values() {
            link.here = link.total.saturating_sub(link.here);
            if link.here == 0 {
                *size = size.saturating_sub(link.bytes);
            } else {
                list_bytes = list_bytes.saturating_add(link.bytes);
                extra.push(link);
            }
        }

        if packed.is_empty() && extra.is_empty() {
            self.data = None;
            self.bytes = ext_bytes;
            return;
        }

        let table = base_table.unwrap_or_else(|| Arc::new(LinkTable::default()));
        self.bytes = ext_bytes.saturating_add(list_bytes);
        self.data = Some(Arc::new(SharedData {
            table,
            ext_bytes,
            entries: packed.into_boxed_slice(),
            extra: (!extra.is_empty()).then(|| Box::new(ResurfacedLinks(extra))),
        }));
    }

    pub(crate) fn unlink_all<'a>(
        nodes: impl Iterator<Item = &'a mut SharedLinks>,
        removed: &HashMap<Key, u32>,
    ) {
        if removed.is_empty() {
            return;
        }
        let fx_removed: FxHashMap<Key, u32> = removed.iter().map(|(&k, &v)| (k, v)).collect();
        let mut updated_tables: FxHashMap<usize, Arc<LinkTable>> = FxHashMap::default();
        let mut updated_data: FxHashMap<usize, (Option<Arc<SharedData>>, u64)> =
            FxHashMap::default();

        for shared in nodes {
            let Some(d) = &shared.data else { continue };
            let ptr = Arc::as_ptr(d) as usize;
            if let Some((new_data, new_bytes)) = updated_data.get(&ptr) {
                shared.data = new_data.clone();
                shared.bytes = *new_bytes;
                continue;
            }
            let touches_packed = PackedIter::new(&d.entries)
                .any(|(id, _)| fx_removed.contains_key(&d.table.key(id)));
            let touches_extra = d
                .extra_slice()
                .iter()
                .any(|link| fx_removed.contains_key(&link.key));
            if !touches_packed && !touches_extra {
                updated_data.insert(ptr, (Some(Arc::clone(d)), shared.bytes));
                continue;
            }
            let new_table = if touches_packed {
                let table_ptr = Arc::as_ptr(&d.table) as usize;
                updated_tables
                    .entry(table_ptr)
                    .or_insert_with(|| Arc::new(d.table.with_unlinked(&fx_removed)))
                    .clone()
            } else {
                Arc::clone(&d.table)
            };

            let mut packed = Vec::with_capacity(d.entries.len());
            let mut new_bytes = shared.bytes;
            if touches_packed {
                for (id, here) in PackedIter::new(&d.entries) {
                    if here < new_table.total(id) {
                        push_packed(&mut packed, id, here);
                    } else {
                        new_bytes = new_bytes.saturating_sub(new_table.bytes(id));
                    }
                }
            } else {
                packed.extend_from_slice(&d.entries);
            }

            let new_extra = if touches_extra {
                let mut kept = Vec::with_capacity(d.extra_slice().len());
                for &(mut link) in d.extra_slice() {
                    if let Some(&count) = fx_removed.get(&link.key) {
                        link.total = link.total.saturating_sub(count);
                    }
                    if link.here < link.total {
                        kept.push(link);
                    } else {
                        new_bytes = new_bytes.saturating_sub(link.bytes);
                    }
                }
                (!kept.is_empty()).then(|| Box::new(ResurfacedLinks(kept)))
            } else {
                d.extra.clone()
            };

            let new_data = (!packed.is_empty() || new_extra.is_some()).then(|| {
                Arc::new(SharedData {
                    table: new_table,
                    ext_bytes: d.ext_bytes,
                    entries: packed.into_boxed_slice(),
                    extra: new_extra,
                })
            });
            updated_data.insert(ptr, (new_data.clone(), new_bytes));
            shared.data = new_data;
            shared.bytes = new_bytes;
        }
    }
}

pub(crate) struct DuplicateTracker {
    table: Option<Arc<LinkTable>>,
    bits: Vec<u64>,
    fallback: Option<FxHashSet<Key>>,
}

impl DuplicateTracker {
    pub(crate) fn new() -> Self {
        Self {
            table: None,
            bits: Vec::new(),
            fallback: None,
        }
    }

    fn migrate_to_fallback(&mut self) {
        let mut set = FxHashSet::default();
        if let Some(t) = self.table.take() {
            for (word_idx, &word) in self.bits.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    let id = (word_idx << 6) + tz;
                    if id < t.len() {
                        set.insert(t.key(id as u32));
                    }
                    w &= w - 1;
                }
            }
        }
        self.bits.clear();
        self.fallback = Some(set);
    }

    pub(crate) fn duplicate_bytes(&mut self, shared: &SharedLinks) -> u64 {
        let Some(d) = &shared.data else {
            return 0;
        };
        if self.fallback.is_none() {
            if d.extra.is_some() {
                self.migrate_to_fallback();
            } else {
                match &self.table {
                    None => {
                        self.bits.resize(d.table.len().div_ceil(64), 0);
                        self.table = Some(Arc::clone(&d.table));
                    }
                    Some(t) if Arc::ptr_eq(&t.base, &d.table.base) => {}
                    Some(_) => self.migrate_to_fallback(),
                }
            }
        }

        if let Some(set) = &mut self.fallback {
            let mut dup = 0u64;
            for (id, _) in PackedIter::new(&d.entries) {
                if !set.insert(d.table.key(id)) {
                    dup += d.table.bytes(id);
                }
            }
            for link in d.extra_slice() {
                if !set.insert(link.key) {
                    dup += link.bytes;
                }
            }
            return dup;
        }

        let mut dup = 0u64;
        for (id, _) in PackedIter::new(&d.entries) {
            let idx = (id >> 6) as usize;
            let bit = 1u64 << (id & 63);
            let word = &mut self.bits[idx];
            if *word & bit != 0 {
                dup += d.table.bytes(id);
            } else {
                *word |= bit;
            }
        }
        dup
    }
}

pub(crate) fn summarize_selection<'a>(
    items: impl Iterator<Item = (u64, &'a SharedLinks)>,
) -> Selection {
    let mut exclusive = 0u64;
    let mut ext_bytes = 0u64;
    let mut with_entries: Vec<&'a SharedData> = Vec::new();
    let mut single_shared_bytes = 0u64;

    for (size, shared) in items {
        exclusive = exclusive.saturating_add(size.saturating_sub(shared.bytes()));
        if let Some(d) = &shared.data {
            ext_bytes = ext_bytes.saturating_add(d.ext_bytes);
            single_shared_bytes = shared.bytes().saturating_sub(d.ext_bytes);
            with_entries.push(d);
        } else {
            ext_bytes = ext_bytes.saturating_add(shared.bytes());
        }
    }

    if with_entries.is_empty() {
        return Selection {
            size: exclusive.saturating_add(ext_bytes),
            shared: ext_bytes,
        };
    }

    if with_entries.len() == 1 {
        let shared = ext_bytes.saturating_add(single_shared_bytes);
        return Selection {
            size: exclusive.saturating_add(shared),
            shared,
        };
    }

    let first_table = &with_entries[0].table;
    let same_table = with_entries
        .iter()
        .all(|d| Arc::ptr_eq(&d.table, first_table) && d.extra.is_none());

    let mut list_size = 0u64;
    let mut list_shared = 0u64;

    if same_table {
        let total_words: usize = with_entries.iter().map(|d| d.entries.len()).sum();
        if total_words * 8 >= first_table.len() {
            let mut counts = vec![0u32; first_table.len()];
            let mut touched = Vec::with_capacity(total_words.min(first_table.len()));
            for d in &with_entries {
                for (id, here) in PackedIter::new(&d.entries) {
                    let c = &mut counts[id as usize];
                    if *c == 0 {
                        touched.push(id);
                    }
                    *c += here;
                }
            }
            for id in touched {
                let here = counts[id as usize];
                let bytes = first_table.bytes(id);
                list_size = list_size.saturating_add(bytes);
                if here < first_table.total(id) {
                    list_shared = list_shared.saturating_add(bytes);
                }
            }
        } else {
            let mut counts: FxHashMap<u32, u32> = FxHashMap::default();
            for d in &with_entries {
                for (id, here) in PackedIter::new(&d.entries) {
                    *counts.entry(id).or_default() += here;
                }
            }
            for (id, here) in counts {
                let bytes = first_table.bytes(id);
                list_size = list_size.saturating_add(bytes);
                if here < first_table.total(id) {
                    list_shared = list_shared.saturating_add(bytes);
                }
            }
        }
    } else {
        let mut counts: FxHashMap<Key, (u64, u32, u32)> = FxHashMap::default();
        for d in &with_entries {
            for (id, here) in PackedIter::new(&d.entries) {
                let key = d.table.key(id);
                let entry = counts
                    .entry(key)
                    .or_insert_with(|| (d.table.bytes(id), d.table.total(id), 0));
                entry.2 += here;
            }
            for link in d.extra_slice() {
                let entry = counts
                    .entry(link.key)
                    .or_insert_with(|| (link.bytes, link.total, 0));
                entry.2 += link.here;
            }
        }
        for (bytes, total, here) in counts.into_values() {
            list_size = list_size.saturating_add(bytes);
            if here < total {
                list_shared = list_shared.saturating_add(bytes);
            }
        }
    }

    Selection {
        size: exclusive
            .saturating_add(ext_bytes)
            .saturating_add(list_size),
        shared: ext_bytes.saturating_add(list_shared),
    }
}

pub(crate) struct LinkCombiner {
    counts: Vec<u32>,
    touched: Vec<u32>,
    packed: Vec<u32>,
}

impl LinkCombiner {
    pub(crate) fn new(table_len: usize) -> Self {
        Self {
            counts: vec![0; table_len],
            touched: Vec::new(),
            packed: Vec::new(),
        }
    }

    pub(crate) fn combine<'a>(
        &mut self,
        walk: &WalkLinks,
        has_direct: bool,
        for_each_direct: impl FnOnce(&mut dyn FnMut(u32)),
        children: impl Iterator<Item = &'a SharedLinks>,
        size: &mut u64,
    ) -> SharedLinks {
        let mut children = children.filter(|child| child.bytes != 0);
        if !has_direct {
            let Some(first) = children.next() else {
                return SharedLinks::default();
            };
            let Some(second) = children.next() else {
                *size = size.saturating_add(first.bytes);
                return first.clone();
            };

            if walk.table.is_empty() {
                let mut ext = first.bytes.saturating_add(second.bytes);
                for child in children {
                    ext = ext.saturating_add(child.bytes);
                }
                *size = size.saturating_add(ext);
                return SharedLinks::external_only(ext);
            }

            let mut ext_bytes = 0u64;
            self.absorb_child(first, &mut ext_bytes);
            self.absorb_child(second, &mut ext_bytes);
            for child in children {
                self.absorb_child(child, &mut ext_bytes);
            }
            return self.finish(&walk.table, ext_bytes, size);
        }

        if walk.table.is_empty() {
            let mut ext = 0u64;
            for_each_direct(&mut |raw_id| {
                if let Some(ResolvedLink::External(bytes)) = walk.resolve(raw_id) {
                    ext = ext.saturating_add(bytes);
                }
            });
            for child in children {
                ext = ext.saturating_add(child.bytes);
            }
            *size = size.saturating_add(ext);
            return SharedLinks::external_only(ext);
        }

        let mut ext_bytes = 0u64;
        for_each_direct(&mut |raw_id| {
            if let Some(resolved) = walk.resolve(raw_id) {
                match resolved {
                    ResolvedLink::External(bytes) => {
                        ext_bytes = ext_bytes.saturating_add(bytes);
                    }
                    ResolvedLink::Table(id) => {
                        let c = &mut self.counts[id as usize];
                        if *c == 0 {
                            self.touched.push(id);
                        }
                        *c += 1;
                    }
                }
            }
        });
        for child in children {
            self.absorb_child(child, &mut ext_bytes);
        }
        self.finish(&walk.table, ext_bytes, size)
    }

    #[inline]
    fn absorb_child(&mut self, child: &SharedLinks, ext_bytes: &mut u64) {
        if let Some(d) = &child.data {
            *ext_bytes = ext_bytes.saturating_add(d.ext_bytes);
            for (id, here) in PackedIter::new(&d.entries) {
                let c = &mut self.counts[id as usize];
                if *c == 0 {
                    self.touched.push(id);
                }
                *c += here;
            }
        } else {
            *ext_bytes = ext_bytes.saturating_add(child.bytes);
        }
    }

    fn finish(
        &mut self,
        table: &Arc<LinkTable>,
        ext_bytes: u64,
        size: &mut u64,
    ) -> SharedLinks {
        *size = size.saturating_add(ext_bytes);
        let mut shared_bytes = ext_bytes;
        self.packed.clear();
        for id in self.touched.drain(..) {
            let here = std::mem::replace(&mut self.counts[id as usize], 0);
            let bytes = table.bytes(id);
            *size = size.saturating_add(bytes);
            if here < table.base_total(id) {
                shared_bytes = shared_bytes.saturating_add(bytes);
                push_packed(&mut self.packed, id, here);
            }
        }
        if self.packed.is_empty() {
            return SharedLinks::external_only(shared_bytes);
        }
        SharedLinks {
            data: Some(Arc::new(SharedData {
                table: Arc::clone(table),
                ext_bytes,
                entries: self.packed.as_slice().into(),
                extra: None,
            })),
            bytes: shared_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_entries_preserve_inline_and_overflow_values() {
        let mut entries = ShardEntries::default();
        let cases: Vec<(u64, i64, u64)> = vec![
            (0, 0, 2),
            (4096, 1_750_000_000, 3),
            (SIZE_MAX_INLINE, MTIME_MAX_INLINE, STAT_NLINK_MASK as u64),
            (SIZE_MAX_INLINE, MTIME_MIN_INLINE, 2),
            (12345, -1, 5),
            (SIZE_MAX_INLINE + 1, 100, 2),
            (4096, MTIME_MAX_INLINE + 1, 2),
            (4096, MTIME_MIN_INLINE - 1, 2),
            (u64::MAX, i64::MIN, u64::MAX),
            (4096, i64::MAX, (STAT_NLINK_MASK as u64) + 1),
        ];
        // Push > ENTRY_CHUNK items to exercise chunk boundaries as well
        let mut ids = Vec::new();
        for round in 0..80 {
            let &(sz, mt, nl) = &cases[round % cases.len()];
            let id = entries.push(sz, mt, nl);
            if round % 3 == 0 {
                entries.mark_multi(id);
            }
            ids.push((id, sz, mt, u32::try_from(nl).unwrap_or(u32::MAX), round % 3 == 0));
        }
        assert_eq!(entries.len(), 80);
        for (id, sz, mt, nl, multi) in ids {
            assert_eq!(entries.get(id), (sz, mt, nl, multi));
            assert_eq!(entries.size_of(id as usize), Some(sz));
        }
        assert_eq!(entries.size_of(80), None);
    }

    #[test]
    fn unlink_all_and_duplicate_tracker_handle_mixed_tables_and_clones() {
        let t1 = Arc::new(LinkTable::single_dev(
            7,
            vec![10, 20],
            vec![1000, 2000],
            vec![3, 2],
        ));
        let t2 = Arc::new(LinkTable::multi_dev(
            vec![(10, 7), (30, 8)],
            vec![1000, 3000],
            vec![3, 2],
        ));
        let make = |table: &Arc<LinkTable>, entries: &[(u32, u32)], ext: u64| {
            let mut packed = Vec::new();
            let mut sum = ext;
            for &(id, here) in entries {
                push_packed(&mut packed, id, here);
                sum += table.bytes(id);
            }
            SharedLinks {
                data: Some(Arc::new(SharedData {
                    table: Arc::clone(table),
                    ext_bytes: ext,
                    entries: packed.into_boxed_slice(),
                    extra: None,
                })),
                bytes: sum,
            }
        };

        let a = make(&t1, &[(0, 1), (1, 1)], 500);
        let b = make(&t2, &[(0, 1), (1, 1)], 200);
        let mut tracker = DuplicateTracker::new();
        assert_eq!(tracker.duplicate_bytes(&a), 0);
        assert_eq!(tracker.duplicate_bytes(&b), 1000);

        let sel = summarize_selection([(4000, &a), (5000, &b)].into_iter());
        // exclusive: (4000-3500) + (5000-4200) = 1300
        // ext: 500 + 200 = 700
        // unique table links: key(10,7) here=2 < 3 (1000, shared), key(20,7) here=1 < 2 (2000, shared), key(30,8) here=1 < 2 (3000, shared)
        assert_eq!(sel.size, 1300 + 700 + 6000);
        assert_eq!(sel.shared, 700 + 6000);

        // Multi-step unlink_all and clone isolation
        let orig = a.clone();
        let mut copy = a.clone();
        let mut removed1 = HashMap::new();
        removed1.insert((10, 7), 1);
        SharedLinks::unlink_all([&mut copy].into_iter(), &removed1);
        // key (10,7) total dropped 3 -> 2, still shared (here 1 < 2)
        assert_eq!(copy.bytes(), 3500);
        assert_eq!(orig.bytes(), 3500);

        SharedLinks::unlink_all([&mut copy].into_iter(), &removed1);
        // key (10,7) total dropped 2 -> 1, no longer shared!
        assert_eq!(copy.bytes(), 2500);
        // Clone must stay untouched
        assert_eq!(orig.bytes(), 3500);
    }
}
