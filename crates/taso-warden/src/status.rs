//! The Warden's status records (spec D115 item 6; step 7 of the Warden
//! as a service, 2026-12-08).
//!
//! One record per Vessel this Warden holds, has refused or failed to
//! start: [`taso_core::decider::StatusItem`].  The table here is where
//! they are kept.  It decides nothing and reads nothing: whoever knows
//! something about a Vessel writes its record, and the control socket's
//! `Status` reads them (S7-a (a)).
//!
//! - **Who writes.**  A Vessel's owner (D115), at each change of its
//!   state and, during a run, between the agent's requests when its newest
//!   Seal, its shipped anchor or a count of its actions changed; and the
//!   Warden, for a Vessel that has no owner here (an entry refused, a
//!   start that failed).  One writer per Vessel at a time: a record is
//!   put whole ([`Table::put`]), never patched by two.
//! - **Who reads.**  `Status` ([`Table::answer`]): it takes the table's
//!   lock for a copy and waits for no owner, so a record is what its
//!   writer last put, at most one gap between two of the agent's requests
//!   old.
//! - **When a record goes.**  When its Vessel is purged, or closed while
//!   no source lists it ([`Table::remove`]).  A Warden that starts has an
//!   empty table: a record says what this Warden saw since it started.
//!
//! Nothing here is stored: the records are the Warden's view, not a
//! contract record.  What they name (Seals, the holding, effects) is in
//! the Vessel's log and the coordinator's.

use std::collections::BTreeMap;
use std::sync::Mutex;

use taso_core::decider::StatusItem;
use taso_core::envelope::ChronicleId;

/// The records, by Vessel id.
#[derive(Debug, Default)]
pub struct Table {
    records: Mutex<BTreeMap<[u8; 16], StatusItem>>,
}

impl Table {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// A writer that panicked holding the lock left a whole record or
    /// none (a put is one insert): the table is read on.
    fn records(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 16], StatusItem>> {
        self.records.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `item` is its Vessel's record now.  Whether that changed anything:
    /// the same record put again changes nothing.
    pub fn put(&self, item: StatusItem) -> bool {
        let mut records = self.records();
        let key = *item.vessel.as_bytes();
        if records.get(&key) == Some(&item) {
            return false;
        }
        records.insert(key, item);
        true
    }

    /// `vessel` has no record any more.  Whether it had one.
    pub fn remove(&self, vessel: ChronicleId) -> bool {
        self.records().remove(vessel.as_bytes()).is_some()
    }

    /// The record of `vessel`.
    pub fn one(&self, vessel: ChronicleId) -> Option<StatusItem> {
        self.records().get(vessel.as_bytes()).cloned()
    }

    /// Every record, in Vessel id order.
    pub fn all(&self) -> Vec<StatusItem> {
        self.records().values().cloned().collect()
    }

    /// What `Status` is answered with: the record of `vessel` (none: no
    /// record of it), or with `None` every record.
    pub fn answer(&self, vessel: Option<ChronicleId>) -> Vec<StatusItem> {
        match vessel {
            Some(v) => self.one(v).into_iter().collect(),
            None => self.all(),
        }
    }

    /// How many records there are.
    pub fn len(&self) -> usize {
        self.records().len()
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.records().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use taso_core::decider::VesselState;
    use taso_core::envelope::Lsn;

    fn id(n: u8) -> ChronicleId {
        ChronicleId::from_bytes([n; 16])
    }

    fn record(n: u8, state: VesselState) -> StatusItem {
        StatusItem {
            vessel: id(n),
            subject: Some(format!("v{n}")),
            uid_slot: Some(u32::from(n)),
            state,
            why: String::new(),
            holding: Some((1, 2)),
            last_seal: None,
            shipped: None,
            last_run: None,
            forks: vec![],
            held: 0,
            unanswered: 0,
            obligations: 0,
        }
    }

    /// A record put is the Vessel's record; put again with something
    /// changed it replaces the one before, whole; the same record put
    /// again changes nothing; removed, the Vessel has none, and removing
    /// it again says so.
    #[test]
    fn a_put_replaces_the_vessels_record_and_a_remove_ends_it() {
        let t = Table::new();
        assert!(t.is_empty());
        assert_eq!(t.one(id(1)), None);
        assert!(t.put(record(1, VesselState::Open)));
        assert_eq!(t.one(id(1)), Some(record(1, VesselState::Open)));
        assert!(!t.put(record(1, VesselState::Open)), "the same again");
        let mut sealed = record(1, VesselState::Running);
        sealed.last_seal = Some((Lsn::new(9), 3));
        assert!(t.put(sealed.clone()));
        assert_eq!(t.one(id(1)), Some(sealed));
        assert_eq!(t.len(), 1);
        assert!(t.remove(id(1)));
        assert!(!t.remove(id(1)));
        assert_eq!(t.one(id(1)), None);
        assert!(t.is_empty());
    }

    /// `Status` of one Vessel is its record or nothing; of all, every
    /// record in Vessel id order, whatever order they were put in.
    #[test]
    fn an_answer_is_one_record_or_all_in_id_order() {
        let t = Table::new();
        for n in [5u8, 1, 9, 3] {
            t.put(record(n, VesselState::Open));
        }
        assert_eq!(t.answer(Some(id(9))), vec![record(9, VesselState::Open)]);
        assert_eq!(t.answer(Some(id(2))), vec![]);
        let all: Vec<u8> = t
            .answer(None)
            .iter()
            .map(|i| i.vessel.as_bytes()[0])
            .collect();
        assert_eq!(all, vec![1, 3, 5, 9]);
    }

    /// Owners write at once, each its own Vessel, while `Status` reads:
    /// every read is whole records only, and at the end each Vessel has
    /// its writer's last record.
    #[test]
    fn writers_of_different_vessels_and_a_reader_do_not_disturb_each_other() {
        let t = Arc::new(Table::new());
        let writers: Vec<_> = (0..8u8)
            .map(|n| {
                let t = t.clone();
                std::thread::spawn(move || {
                    for turn in 0..200u64 {
                        let mut r = record(n, VesselState::Running);
                        r.last_seal = Some((Lsn::new(turn * 2), turn));
                        r.held = turn;
                        t.put(r);
                    }
                })
            })
            .collect();
        let reader = {
            let t = t.clone();
            std::thread::spawn(move || {
                for _ in 0..200 {
                    for r in t.answer(None) {
                        let (lsn, turn) = r.last_seal.unwrap();
                        assert_eq!(lsn.get(), turn * 2, "a whole record");
                        assert_eq!(r.held, turn, "a whole record");
                    }
                }
            })
        };
        for w in writers {
            w.join().unwrap();
        }
        reader.join().unwrap();
        assert_eq!(t.len(), 8);
        for r in t.all() {
            assert_eq!(r.last_seal, Some((Lsn::new(398), 199)));
        }
    }

    /// A writer that panics with the lock held does not end the table:
    /// what was put before is still read, and it is written on.
    #[test]
    fn a_panic_under_the_lock_does_not_end_the_table() {
        let t = Arc::new(Table::new());
        t.put(record(1, VesselState::Open));
        let t2 = t.clone();
        let _ = std::thread::spawn(move || {
            let _held = t2.records.lock().unwrap();
            panic!("a writer panics");
        })
        .join();
        assert_eq!(t.one(id(1)), Some(record(1, VesselState::Open)));
        assert!(t.put(record(2, VesselState::Open)));
        assert_eq!(t.len(), 2);
    }
}
