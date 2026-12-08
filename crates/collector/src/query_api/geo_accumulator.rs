use std::collections::HashMap;

use rusqlite::{Connection, params};
use serde_json::{Value, json};

const GEO_SPILL_GROUP_LIMIT: usize = 4096;

struct GeoSpillStore {
    db: Connection,
}

impl GeoSpillStore {
    fn open_private_temp() -> rusqlite::Result<Self> {
        let db = Connection::open("")?;
        db.execute_batch(
            "PRAGMA temp_store=FILE; PRAGMA cache_size=-2048; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
                CREATE TABLE countries(code TEXT NOT NULL,name TEXT NOT NULL,hi INTEGER NOT NULL,lo INTEGER NOT NULL,PRIMARY KEY(code,name)) WITHOUT ROWID;
                CREATE TABLE asns(asn INTEGER NOT NULL,organization TEXT NOT NULL,hi INTEGER NOT NULL,lo INTEGER NOT NULL,PRIMARY KEY(asn,organization)) WITHOUT ROWID;",
        )?;
        Ok(Self { db })
    }

    fn flush_batch(
        &mut self,
        countries: &HashMap<(String, String), u64>,
        asns: &HashMap<(u32, String), u64>,
    ) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        // Store unsigned counters as two 32-bit words; SQLite INTEGER alone
        // cannot represent the full saturating u64 range used by the API.
        let update = "hi=CASE WHEN hi+excluded.hi+(lo+excluded.lo)/4294967296>4294967295 THEN 4294967295 ELSE hi+excluded.hi+(lo+excluded.lo)/4294967296 END, lo=CASE WHEN hi+excluded.hi+(lo+excluded.lo)/4294967296>4294967295 THEN 4294967295 ELSE (lo+excluded.lo)%4294967296 END";
        {
            let mut country = tx.prepare(&format!(
                "INSERT INTO countries VALUES(?1,?2,?3,?4) ON CONFLICT(code,name) DO UPDATE SET {update}"
            ))?;
            for ((code, name), bytes) in countries {
                country.execute(params![
                    code,
                    name,
                    i64::try_from(bytes >> 32).expect("high word fits i64"),
                    i64::try_from(bytes & u64::from(u32::MAX)).expect("low word fits i64")
                ])?;
            }
            let mut asn = tx.prepare(&format!(
                "INSERT INTO asns VALUES(?1,?2,?3,?4) ON CONFLICT(asn,organization) DO UPDATE SET {update}"
            ))?;
            for ((number, organization), bytes) in asns {
                asn.execute(params![
                    number,
                    organization,
                    i64::try_from(bytes >> 32).expect("high word fits i64"),
                    i64::try_from(bytes & u64::from(u32::MAX)).expect("low word fits i64")
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn finish_summary(&self, unknown: u64) -> rusqlite::Result<Value> {
        let mut top_countries = Vec::new();
        let mut distribution = Vec::new();
        let mut other = 0_u64;
        let mut has_other = false;
        let visible = if unknown > 0 { 4 } else { 5 };
        let mut stmt = self.db.prepare(
            "SELECT code,name,hi,lo FROM countries ORDER BY hi DESC,lo DESC,code ASC,name ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut index = 0;
        while let Some(row) = rows.next()? {
            let bytes = words(row.get(2)?, row.get(3)?);
            if index < 5 {
                let value = json!({"country_code": row.get::<_, String>(0)?, "country_name": row.get::<_, String>(1)?, "bytes": bytes});
                top_countries.push(value.clone());
                if index < visible {
                    distribution.push(value);
                }
            }
            if index >= visible {
                other = other.saturating_add(bytes);
                has_other = true;
            }
            index += 1;
        }
        if has_other {
            distribution.push(json!({"country_code":"other","country_name":"Other","bytes":other}));
        }
        if unknown > 0 {
            distribution
                .push(json!({"country_code":"unknown","country_name":"Unknown","bytes":unknown}));
        }
        distribution.sort_by(|a, b| b["bytes"].as_u64().cmp(&a["bytes"].as_u64()));
        let mut stmt = self.db.prepare("SELECT asn,organization,hi,lo FROM asns ORDER BY hi DESC,lo DESC,asn ASC,organization ASC LIMIT 5")?;
        let top_asns = stmt
            .query_map([], |row| {
                Ok(json!({"asn": row.get::<_, u32>(0)?, "organization": row.get::<_, String>(1)?, "bytes": words(row.get(2)?, row.get(3)?)}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(
            json!({"enabled":true,"top_countries":top_countries,"top_asns":top_asns,"country_distribution":distribution}),
        )
    }
}

pub(super) struct GeoAccumulator {
    countries: HashMap<(String, String), u64>,
    asns: HashMap<(u32, String), u64>,
    unknown: u64,
    spill: Option<GeoSpillStore>,
    spill_limit: usize,
}

impl GeoAccumulator {
    pub(super) fn new() -> Self {
        Self {
            countries: HashMap::new(),
            asns: HashMap::new(),
            unknown: 0,
            spill: None,
            spill_limit: GEO_SPILL_GROUP_LIMIT,
        }
    }

    pub(super) fn add_unknown(&mut self, bytes: u64) {
        self.unknown = self.unknown.saturating_add(bytes);
    }

    pub(super) fn add_country(
        &mut self,
        code: String,
        name: String,
        bytes: u64,
    ) -> rusqlite::Result<()> {
        let total = self.countries.entry((code, name)).or_default();
        *total = total.saturating_add(bytes);
        self.maybe_flush()
    }

    pub(super) fn add_asn(
        &mut self,
        asn: u32,
        organization: String,
        bytes: u64,
    ) -> rusqlite::Result<()> {
        let total = self.asns.entry((asn, organization)).or_default();
        *total = total.saturating_add(bytes);
        self.maybe_flush()
    }

    fn maybe_flush(&mut self) -> rusqlite::Result<()> {
        if self.countries.len() + self.asns.len() < self.spill_limit {
            return Ok(());
        }
        self.flush()
    }

    fn flush(&mut self) -> rusqlite::Result<()> {
        if self.spill.is_none() {
            self.spill = Some(GeoSpillStore::open_private_temp()?);
        }
        self.spill
            .as_mut()
            .expect("spill store initialized")
            .flush_batch(&self.countries, &self.asns)?;
        self.countries.clear();
        self.asns.clear();
        Ok(())
    }

    pub(super) fn finish(mut self) -> rusqlite::Result<Value> {
        if self.spill.is_none() {
            return Ok(super::geo_summary_value(
                self.countries,
                self.asns,
                self.unknown,
            ));
        }
        self.flush()?;
        self.spill
            .as_ref()
            .expect("spill store initialized")
            .finish_summary(self.unknown)
    }
}

fn words(hi: u32, lo: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_matches_in_memory_with_unsigned_saturation() {
        let mut spill = GeoAccumulator::new();
        spill.spill_limit = 3;
        let mut memory = GeoAccumulator::new();
        for accumulator in [&mut spill, &mut memory] {
            for n in 0..9_u32 {
                accumulator
                    .add_country(format!("C{n}"), format!("Country {n}"), u64::from(n) * 100)
                    .unwrap();
                accumulator
                    .add_asn(n, format!("Org {n}"), u64::from(n) * 100)
                    .unwrap();
            }
            for value in [u64::MAX - 10, 9, 10] {
                accumulator
                    .add_country("C0".into(), "Country 0".into(), value)
                    .unwrap();
                accumulator.add_asn(0, "Org 0".into(), value).unwrap();
            }
            accumulator.add_unknown(17);
        }
        assert!(spill.spill.is_some());
        assert_eq!(spill.finish().unwrap(), memory.finish().unwrap());
    }

    #[test]
    fn spill_matches_in_memory_without_unknown_and_with_carry() {
        let mut spill = GeoAccumulator::new();
        spill.spill_limit = 2;
        let mut memory = GeoAccumulator::new();
        for accumulator in [&mut spill, &mut memory] {
            for n in 0..12_u32 {
                accumulator
                    .add_country(format!("C{n:02}"), format!("Country {n}"), u64::from(n))
                    .unwrap();
                accumulator
                    .add_asn(n, format!("Org {n}"), u64::from(n))
                    .unwrap();
            }
            for value in [u64::from(u32::MAX), 5, 1_u64 << 63] {
                accumulator
                    .add_country("C00".into(), "Country 0".into(), value)
                    .unwrap();
                accumulator.add_asn(0, "Org 0".into(), value).unwrap();
            }
        }
        assert_eq!(spill.finish().unwrap(), memory.finish().unwrap());
    }

    #[test]
    fn spill_store_only_opens_at_threshold_boundary() {
        let mut accumulator = GeoAccumulator::new();
        accumulator.spill_limit = 3;
        accumulator
            .add_country("US".into(), "United States".into(), 10)
            .unwrap();
        accumulator.add_asn(13335, "Cloudflare".into(), 20).unwrap();
        assert!(accumulator.spill.is_none());

        accumulator
            .add_country("DE".into(), "Germany".into(), 30)
            .unwrap();
        assert!(accumulator.spill.is_some());
        assert!(accumulator.countries.is_empty());
        assert!(accumulator.asns.is_empty());
        let summary = accumulator.finish().unwrap();
        assert_eq!(summary["top_countries"][0]["country_code"], "DE");
        assert_eq!(summary["top_asns"][0]["asn"], 13335);
    }
}
