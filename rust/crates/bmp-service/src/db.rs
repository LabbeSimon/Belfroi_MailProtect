//! SQLite access with the transaction behaviour of Python's `sqlite3` module (legacy mode):
//! a write opens a transaction that stays open until `commit()`; dropping the connection rolls
//! back what was not committed.

use std::time::Duration;

use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, Params, Row};

use crate::Error;

pub struct Db {
    conn: Connection,
}

/// A text column, read leniently (numbers are rendered, NULL and blobs give `None`).
pub fn text(row: &Row, name: &str) -> rusqlite::Result<Option<String>> {
    Ok(match row.get_ref(name)? {
        ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        ValueRef::Null | ValueRef::Blob(_) => None,
    })
}

impl Db {
    pub fn open(path: &str) -> Result<Db, Error> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(10))?;
        Ok(Db { conn })
    }

    /// INSERT / UPDATE / DELETE, inside the current transaction (opened if needed).
    pub fn write<P: Params>(&self, sql: &str, params: P) -> Result<usize, Error> {
        if self.conn.is_autocommit() {
            self.conn.execute_batch("BEGIN")?;
        }
        Ok(self.conn.execute(sql, params)?)
    }

    pub fn commit(&self) -> Result<(), Error> {
        if !self.conn.is_autocommit() {
            self.conn.execute_batch("COMMIT")?;
        }
        Ok(())
    }

    pub fn query<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<Vec<T>, Error>
    where
        P: Params,
        F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
    {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params, f)?.collect::<rusqlite::Result<Vec<T>>>()?;
        Ok(rows)
    }

    pub fn count<P: Params>(&self, sql: &str, params: P) -> Result<i64, Error> {
        let v: Value = self.conn.query_row(sql, params, |r| r.get(0))?;
        Ok(match v {
            Value::Integer(i) => i,
            _ => 0,
        })
    }

    /// `setting(c, k, default="")`; a NULL value reads as the default too.
    pub fn setting(&self, k: &str) -> Result<String, Error> {
        let rows = self.query("SELECT v FROM settings WHERE k=?", [k], |r| text(r, "v"))?;
        Ok(rows.into_iter().next().flatten().unwrap_or_default())
    }

    pub fn set_setting(&self, k: &str, v: &str) -> Result<(), Error> {
        self.write(
            "INSERT INTO settings(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            [k, v],
        )?;
        self.commit()
    }
}
