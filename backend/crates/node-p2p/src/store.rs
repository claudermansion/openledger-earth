//! Append-only `SQLite` storage.
//!
//! Triggers abort every `UPDATE`, `DELETE` and replacing `INSERT`. A reset does
//! not remove anything; it starts a new epoch. Someone with write access to the
//! file can still drop the triggers, so the chain is re-verified when loading.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use ai_guardian::GuardianLogEntry;
use ledger_kernel::SupplyChainEvent;
use rusqlite::{Connection, params};

use crate::StateError;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ledger_epochs (epoch INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS admitted_issuers (pubkey TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS supply_chain_events (
    epoch INTEGER NOT NULL REFERENCES ledger_epochs,
    batch_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    event_json TEXT NOT NULL,
    PRIMARY KEY (epoch, batch_id, step_index)
);
CREATE TABLE IF NOT EXISTS guardian_log (
    epoch INTEGER NOT NULL REFERENCES ledger_epochs,
    id INTEGER NOT NULL,
    entry_json TEXT NOT NULL,
    halt_reason TEXT,
    PRIMARY KEY (epoch, id)
);
";

/// Table name and the condition under which an insert would replace a row.
const APPEND_ONLY: [(&str, &str); 4] = [
    ("ledger_epochs", "epoch = NEW.epoch"),
    ("admitted_issuers", "pubkey = NEW.pubkey"),
    (
        "supply_chain_events",
        "epoch = NEW.epoch AND batch_id = NEW.batch_id AND step_index = NEW.step_index",
    ),
    ("guardian_log", "epoch = NEW.epoch AND id = NEW.id"),
];

/// A log entry and, for alerts, why the batch was halted.
pub(crate) type StoredLog = (GuardianLogEntry, Option<String>);

#[derive(Debug)]
pub(crate) struct Store {
    connection: Mutex<Connection>,
}

impl Store {
    pub(crate) fn open(path: &Path) -> Result<Self, StateError> {
        Self::init(Connection::open(path)?)
    }

    pub(crate) fn in_memory() -> Result<Self, StateError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(connection: Connection) -> Result<Self, StateError> {
        // In-memory databases report "memory" instead of "wal".
        connection.pragma_update(None, "journal_mode", "wal")?;
        connection.pragma_update(None, "synchronous", "full")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.execute_batch(SCHEMA)?;
        for (table, same_row) in APPEND_ONLY {
            connection.execute_batch(&format!(
                "CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table}
                 BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;
                 CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table}
                 BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;
                 CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
                 WHEN EXISTS (SELECT 1 FROM {table} WHERE {same_row})
                 BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;"
            ))?;
        }
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic cannot leave SQLite half written, so poisoning is harmless.
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that `pubkey` was admitted at some point.
    pub(crate) fn record_issuer(&self, pubkey: &str) -> Result<(), StateError> {
        self.lock().execute(
            "INSERT INTO admitted_issuers SELECT ?1
             WHERE NOT EXISTS (SELECT 1 FROM admitted_issuers WHERE pubkey = ?1)",
            [pubkey],
        )?;
        Ok(())
    }

    /// Every key that was ever admitted.
    pub(crate) fn recorded_issuers(&self) -> Result<Vec<String>, StateError> {
        let connection = self.lock();
        let mut statement = connection.prepare("SELECT pubkey FROM admitted_issuers")?;
        let rows = statement.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest epoch, or `None` for a fresh database.
    pub(crate) fn current_epoch(&self) -> Result<Option<i64>, StateError> {
        Ok(self
            .lock()
            .query_row("SELECT MAX(epoch) FROM ledger_epochs", [], |row| row.get(0))?)
    }

    /// Writes a complete new epoch atomically.
    pub(crate) fn start_epoch<'a>(
        &self,
        epoch: i64,
        events: impl Iterator<Item = &'a SupplyChainEvent>,
        logs: &[StoredLog],
    ) -> Result<(), StateError> {
        let mut connection = self.lock();
        let transaction = connection.transaction()?;
        transaction.execute("INSERT INTO ledger_epochs VALUES (?1)", [epoch])?;
        for event in events {
            insert_event(&transaction, epoch, event)?;
        }
        for log in logs {
            insert_log(&transaction, epoch, log)?;
        }
        Ok(transaction.commit()?)
    }

    /// Appends the outcome of one submission atomically.
    pub(crate) fn append(
        &self,
        epoch: i64,
        event: Option<&SupplyChainEvent>,
        log: &StoredLog,
    ) -> Result<(), StateError> {
        let mut connection = self.lock();
        let transaction = connection.transaction()?;
        if let Some(event) = event {
            insert_event(&transaction, epoch, event)?;
        }
        insert_log(&transaction, epoch, log)?;
        Ok(transaction.commit()?)
    }

    /// Events of an epoch in insertion order.
    pub(crate) fn events(&self, epoch: i64) -> Result<Vec<SupplyChainEvent>, StateError> {
        let connection = self.lock();
        let mut statement = connection.prepare(
            "SELECT event_json FROM supply_chain_events WHERE epoch = ?1 ORDER BY rowid",
        )?;
        let rows = statement.query_map([epoch], |row| row.get::<_, String>(0))?;
        rows.map(|json| Ok(serde_json::from_str(&json?)?)).collect()
    }

    /// Log entries of an epoch, oldest first.
    pub(crate) fn logs(&self, epoch: i64) -> Result<Vec<StoredLog>, StateError> {
        let connection = self.lock();
        let mut statement = connection.prepare(
            "SELECT entry_json, halt_reason FROM guardian_log WHERE epoch = ?1 ORDER BY id",
        )?;
        let rows = statement.query_map([epoch], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        rows.map(|row| {
            let (json, halt_reason) = row?;
            Ok((serde_json::from_str(&json)?, halt_reason))
        })
        .collect()
    }

    #[cfg(test)]
    pub(crate) fn execute(&self, sql: &str) -> rusqlite::Result<usize> {
        self.lock().execute(sql, [])
    }
}

fn insert_event(
    connection: &Connection,
    epoch: i64,
    event: &SupplyChainEvent,
) -> Result<(), StateError> {
    connection.execute(
        "INSERT INTO supply_chain_events VALUES (?1, ?2, ?3, ?4)",
        params![
            epoch,
            event.batch_id,
            event.step_index,
            serde_json::to_string(event)?
        ],
    )?;
    Ok(())
}

fn insert_log(
    connection: &Connection,
    epoch: i64,
    (entry, halt_reason): &StoredLog,
) -> Result<(), StateError> {
    let id = i64::try_from(entry.id).map_err(|_| StateError::Corrupted("Log-ID".into()))?;
    connection.execute(
        "INSERT INTO guardian_log VALUES (?1, ?2, ?3, ?4)",
        params![epoch, id, serde_json::to_string(entry)?, halt_reason],
    )?;
    Ok(())
}
