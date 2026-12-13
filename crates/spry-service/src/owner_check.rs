//! A short-lived check of access to the configured Spry owner screen.
//! This is a statement by this service, never a credential or proof of hosting.
use serde_json::{Value, json};
use spry_access::{Authority, Refused, Result};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const TTL: u64 = 120;
const INVALID: Refused = Refused(400, "Invalid owner check.");
const MISSING: Refused = Refused(403, "Start a new check in KithMoot.");
const UNAVAILABLE: Refused = Refused(503, "Owner check unavailable.");

#[derive(Default)]
pub(crate) struct Checks(HashMap<String, Pending>);
struct Pending {
    challenge: String,
    code: String,
    confirmed: bool,
    started: Instant,
    expires: u64,
}

impl Checks {
    // Called under the authority lock. At most one entry per live pairing.
    pub(crate) fn handle(
        &mut self,
        auth: &Authority,
        key: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<Value> {
        self.0.retain(|id, p| {
            auth.has_pairing(id)
                && now < p.expires
                && p.started.elapsed() < Duration::from_secs(TTL)
        });
        let fields = body.as_object().ok_or(INVALID)?.len();
        if path == "/v1/owner/confirm" {
            if !auth.config.owners.contains(key) {
                return Err(Refused(403, "Owner approval required."));
            }
            let code = body["code"]
                .as_str()
                .filter(|s| fields == 1 && s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()))
                .ok_or(INVALID)?;
            let entry = self
                .0
                .values_mut()
                .find(|p| !p.confirmed && p.code == code)
                .ok_or(MISSING)?;
            entry.confirmed = true;
            return Ok(json!({"confirmed":true}));
        }

        let id = body["pairing"].as_str().ok_or(INVALID)?;
        if !auth.pairing_authorises(id, key) || auth.config.owners.contains(key) {
            return Err(MISSING);
        }
        let challenge = body["challenge"]
            .as_str()
            .filter(|s| {
                fields == 3
                    && s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or(INVALID)?;
        match body["action"].as_str() {
            Some("start") => {
                let code = self.fresh_code()?;
                let expires = now.checked_add(TTL).ok_or(UNAVAILABLE)?;
                let result = json!({"v":1,"challenge":challenge,"code":code,"expiresAt":expires});
                self.0.insert(
                    id.to_owned(),
                    Pending {
                        challenge: challenge.to_owned(),
                        code,
                        confirmed: false,
                        started: Instant::now(),
                        expires,
                    },
                );
                Ok(result)
            }
            Some("check") => {
                let p = self
                    .0
                    .get(id)
                    .filter(|p| p.challenge == challenge)
                    .ok_or(MISSING)?;
                let result = json!({"v":1,"challenge":challenge,"confirmed":p.confirmed,"expiresAt":p.expires});
                if p.confirmed {
                    self.0.remove(id);
                }
                Ok(result)
            }
            _ => Err(INVALID),
        }
    }

    fn fresh_code(&self) -> Result<String> {
        for _ in 0..16 {
            let value = getrandom::u32().map_err(|_| UNAVAILABLE)?;
            if value >= 4_200_000_000 {
                continue;
            }
            let code = format!("{:08}", value % 100_000_000);
            if !self.0.values().any(|p| p.code == code) {
                return Ok(code);
            }
        }
        Err(UNAVAILABLE)
    }
}
