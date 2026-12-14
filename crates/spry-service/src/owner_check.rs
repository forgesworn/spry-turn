//! A short-lived check of access to the configured Spry owner screen.
//! This is a statement by this service, never a credential or proof of hosting.
use serde_json::{Value, json};
use spry_access::{Authority, Refused, Result};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

// Clients reject an expiry more than two minutes ahead of their own
// clock. Leave five seconds for clock differences without extending the
// client window. The code and any test grant have the same deadline.
const TTL: u64 = 115;
const INVALID: Refused = Refused(400, "Invalid owner check.");
const MISSING: Refused = Refused(403, "Start a new check in KithMoot.");
const UNAVAILABLE: Refused = Refused(503, "Owner check unavailable.");

#[derive(Default)]
pub(crate) struct Checks(HashMap<String, Pending>);
struct Pending {
    challenge: String,
    code: String,
    confirmed: bool,
    revoke_test: bool,
    started: Instant,
    expires: u64,
}

impl Checks {
    // Called under the authority lock. At most one entry per live pairing.
    pub(crate) fn handle(
        &mut self,
        auth: &mut Authority,
        key: &str,
        path: &str,
        body: &Value,
        now: u64,
        live: bool,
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
            let (pair, entry) = self
                .0
                .iter_mut()
                .find(|(_, p)| !p.confirmed && p.code == code)
                .ok_or(MISSING)?;
            if entry.revoke_test && (!live || !auth.end_owner_test(pair)) {
                return Err(MISSING);
            }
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
            Some(action @ ("start" | "start-probe")) => {
                let revoke_test = action == "start-probe";
                if revoke_test && !live {
                    return Err(Refused(409, "Live revocation unavailable."));
                }
                let code = self.fresh_code()?;
                let expires = now.checked_add(TTL).ok_or(UNAVAILABLE)?;
                let mut result =
                    json!({"v":1,"challenge":challenge,"code":code,"expiresAt":expires});
                if revoke_test {
                    result["grant"] = json!(auth.begin_owner_test(id, key, now, expires)?);
                } else {
                    auth.end_owner_test(id);
                }
                self.0.insert(
                    id.to_owned(),
                    Pending {
                        challenge: challenge.to_owned(),
                        code,
                        confirmed: false,
                        revoke_test,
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
