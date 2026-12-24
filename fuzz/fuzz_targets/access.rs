#![no_main]
#![forbid(unsafe_code)]

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use spry_access::{Authority, Config, PUBLIC_TTL, Seal, hash};
use spry_link::identity::Identity;
use spry_turn::auth;
use std::{collections::HashMap, sync::OnceLock};

const START: u64 = 1_800_000_000;
const SECRET: [u8; 32] = [0x5a; 32];
const ENDPOINT: &str = "https://relay.example";
const STEPS: usize = 24;
const PATHS: [&str; 12] = [
    "/v1/pairings",
    "/v1/pairings/claim",
    "/v1/pairings/list",
    "/v1/pairings/remove",
    "/v1/pairings/remove-self",
    "/v1/owner/grants/list",
    "/v1/owner/grants/remove",
    "/v1/grants",
    "/v1/grants/remove",
    "/v1/grants/devices",
    "/v1/grants/vouch",
    "/v1/credentials",
];
/// Paths only the relay's owner may use.
const OWNER: [&str; 5] = [PATHS[0], PATHS[2], PATHS[3], PATHS[5], PATHS[6]];

/// The owner and three others, each a generated signing key.
fn identity(actor: usize) -> Identity {
    Identity::from_secret(&[actor as u8 + 1; 32]).expect("generated fuzz key")
}

fn keys() -> &'static [String; 4] {
    static KEYS: OnceLock<[String; 4]> = OnceLock::new();
    KEYS.get_or_init(|| [0, 1, 2, 3].map(|actor| identity(actor).public_key()))
}

struct Session {
    authority: Authority,
    now: u64,
    /// The newest pairing code, pairing and grant, for `$code`, `$pair` and
    /// `$grant` in later bodies. They are random, so mutation cannot find them.
    code: String,
    pair: String,
    grant: String,
    /// Each live pairing and the key that claimed it.
    claimed: HashMap<String, String>,
    /// Each grant token issued and its pairing.
    issued: HashMap<String, String>,
    proofs: u32,
}

impl Session {
    fn fill(&self, text: &str) -> String {
        let keys = keys();
        text.replace("$code", &self.code)
            .replace("$pair", &self.pair)
            .replace("$grant", &self.grant)
            .replace("$scope", &"5".repeat(64))
            .replace("$o", &keys[0])
            .replace("$a", &keys[1])
            .replace("$b", &keys[2])
            .replace("$c", &keys[3])
    }

    fn request(&mut self, actor: usize, path: &str, limited: bool, body: &str) {
        let body: Value = serde_json::from_str(&self.fill(body)).unwrap_or(Value::Null);
        let key = &keys()[actor];
        let deadline = limited.then_some(self.now + 120);
        // Read before the request: removing a pairing forgets who claimed it.
        let claimant = |name: &str| {
            body.get(name)
                .and_then(Value::as_str)
                .and_then(|pairing| self.claimed.get(pairing))
                .cloned()
        };
        let (by_id, by_pairing) = (claimant("id"), claimant("pairing"));
        let reply = match self
            .authority
            .handle_limited(path, key, &body, self.now, deadline)
        {
            Ok(reply) => reply,
            Err(refusal) => {
                assert!(
                    matches!(refusal.0, 400 | 401 | 403 | 404 | 409 | 429 | 503),
                    "status {}",
                    refusal.0
                );
                return;
            }
        };
        assert!(
            !OWNER.contains(&path) || actor == 0,
            "{path} answered a key that is not the owner's"
        );
        let field = |value: &Value, name: &str| -> String {
            value[name].as_str().expect("a text field").to_owned()
        };
        match path {
            "/v1/pairings" => {
                let url = field(&reply, "url");
                let (_, payload) = url.split_once("#spry=").expect("a pairing link");
                let link: Value =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
                        .expect("a pairing payload");
                self.code = field(&link, "code");
                assert_eq!(reply["expiresAt"], json!(self.now + 300));
            }
            "/v1/pairings/claim" => {
                self.pair = field(&reply, "id");
                self.claimed.insert(self.pair.clone(), key.clone());
            }
            "/v1/pairings/remove" | "/v1/pairings/remove-self" => {
                let id = field(&body, "id");
                assert!(
                    path == "/v1/pairings/remove" || by_id.as_ref() == Some(key),
                    "a pairing was removed by a key that did not claim it"
                );
                self.claimed.remove(&id);
                assert!(!self.authority.has_pairing(&id));
            }
            "/v1/grants" => {
                assert_eq!(
                    by_pairing.as_ref(),
                    Some(key),
                    "a grant for another's pairing"
                );
                self.grant = field(&reply, "token");
                self.issued
                    .insert(self.grant.clone(), field(&body, "pairing"));
            }
            "/v1/grants/remove" | "/v1/grants/devices" => {
                assert_eq!(
                    by_pairing.as_ref(),
                    Some(key),
                    "a change to another's pairing"
                );
            }
            "/v1/credentials" => {
                let token = field(&body, "grant");
                let pairing = self
                    .issued
                    .get(&token)
                    .expect("credentials for a token that was never issued");
                assert!(
                    self.claimed.contains_key(pairing),
                    "credentials under a removed pairing"
                );
                let username = field(&reply, "username");
                let expires = reply["expiresAt"].as_u64().expect("an expiry");
                assert!(self.now < expires && expires <= self.now + 300);
                assert!(deadline.is_none_or(|deadline| expires <= deadline));
                assert!(reply["accessExpiresAt"].as_u64() >= Some(expires));
                // The relay must accept exactly what was issued.
                assert_eq!(auth::expires(&username), Some(expires));
                assert_eq!(
                    reply["credential"],
                    json!(auth::credential(&SECRET, &username))
                );
                assert!(self.authority.credential_access(&token, key, self.now));
            }
            _ => (),
        }
    }

    /// A request proof signed as `actor`, with one thing wrong when `fault`
    /// is 1 to 8.
    fn proof(&mut self, actor: usize, fault: u8, path: &str, body: &str) {
        self.proofs += 1;
        let mut tags = vec![
            vec!["u".to_owned(), format!("{ENDPOINT}{path}")],
            vec!["method".to_owned(), "POST".to_owned()],
            vec!["payload".to_owned(), hash(body)],
            vec!["nonce".to_owned(), format!("{:043}", self.proofs)],
        ];
        let (mut created, mut kind) = (self.now, 27235);
        match fault {
            1 => tags[0][1].push('x'),
            2 => tags[1][1] = "GET".to_owned(),
            3 => tags[2][1] = hash("another body"),
            4 => tags[3][1].push('!'),
            5 => created -= 61,
            6 => created += 61,
            7 => kind = 1,
            8 => tags.push(tags[0].clone()),
            _ => (),
        }
        let event = identity(actor)
            .sign_with_aux(kind, tags, String::new(), created, &[0x17; 32])
            .expect("a signed proof");
        let header = format!(
            "Nostr {}",
            STANDARD.encode(serde_json::to_vec(&event).expect("an event"))
        );
        let mut present = |body: &str| {
            self.authority
                .authenticate(&header, path, body.as_bytes(), self.now)
                .ok()
        };
        // A refusal must not spend the proof, and acceptance must.
        assert_eq!(present(&format!("{body} ")), None);
        let accepted = present(body);
        if (1..=8).contains(&fault) {
            assert_eq!(accepted, None, "a proof with fault {fault} was accepted");
        } else {
            assert_eq!(accepted.as_ref(), Some(&keys()[actor]));
            assert_eq!(present(body), None, "a proof was accepted twice");
        }
    }

    fn check(&self) {
        for (pairing, claimant) in &self.claimed {
            assert!(self.authority.has_pairing(pairing));
            for key in keys() {
                assert_eq!(
                    self.authority.pairing_authorises(pairing, key),
                    key == claimant
                );
            }
        }
        assert_eq!(self.authority.has_pairings(), !self.claimed.is_empty());
    }

    fn step(&mut self, line: &str) {
        let (head, rest) = line.split_once(' ').unwrap_or((line, ""));
        let mut marks = head.chars();
        let digit = |mark: Option<char>| mark.and_then(|mark| mark.to_digit(16)).unwrap_or(0);
        match marks.next() {
            Some(actor @ ('o' | 'a' | 'b' | 'c')) => {
                let actor = "oabc".find(actor).expect("matched above");
                let limited = head.ends_with('!');
                let path = match marks.next().and_then(|mark| mark.to_digit(16)) {
                    Some(index) => PATHS[index as usize % PATHS.len()],
                    None => head.get(1..).unwrap_or(""),
                };
                self.request(actor, path, limited, rest);
            }
            Some('s') => {
                let actor = digit(marks.next()) as usize % 4;
                let fault = digit(marks.next()) as u8;
                let path = PATHS[digit(marks.next()) as usize % PATHS.len()];
                self.proof(actor, fault, path, rest);
            }
            // Nothing built by mutation carries a valid signature.
            Some('h') => {
                for path in [PATHS[0], PATHS[11]] {
                    let refused = self.authority.authenticate(rest, path, b"{}", self.now);
                    assert!(refused.is_err(), "an unsigned proof was accepted");
                }
                let _ = self.authority.admit_known_key_claim(rest, self.now);
            }
            Some('p') => {
                let body = serde_json::from_str(rest).unwrap_or(Value::Null);
                let admitted = self.authority.public_rate("192.0.2.1", self.now);
                let issued = self.authority.public_credentials(&body, self.now);
                if !self.authority.config.public {
                    assert!(admitted.is_err() && issued.is_err(), "public mode is off");
                }
                if let Ok(reply) = issued {
                    let username = reply["username"].as_str().expect("a username");
                    assert_eq!(reply["expiresAt"], json!(self.now + PUBLIC_TTL));
                    assert_eq!(auth::expires(username), Some(self.now + PUBLIC_TTL));
                    assert_eq!(
                        reply["credential"],
                        json!(auth::credential(&SECRET, username))
                    );
                }
            }
            Some('r') => {
                let _ = self.authority.rate(rest, self.now);
                let _ = self.authority.key_rate(rest, self.now);
            }
            Some('t') => {
                let seconds = head.get(1..).and_then(|text| text.parse::<u32>().ok());
                self.now += u64::from(seconds.unwrap_or(1).min(40 * 86_400));
                self.authority.sweep(self.now);
            }
            Some('x') => {
                let token = self.fill(rest);
                for key in keys() {
                    assert!(
                        !self.authority.credential_access(&token, key, self.now)
                            || self.issued.contains_key(&token),
                        "access under a token that was never issued"
                    );
                }
            }
            _ => (),
        }
    }
}

// The pairing and access authority as its HTTP host calls it. The first line
// sets options; each later line is one step, described in `Session::step`.
// Bodies are JSON in which `$code`, `$pair`, `$grant`, `$scope` and the keys
// `$o`, `$a`, `$b` and `$c` stand for values only a running authority knows.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let options = lines.next().unwrap_or("");
    let mut config = Config::new(ENDPOINT, "https://app.example/", &keys()[0], &SECRET, None)
        .expect("a valid configuration");
    config.ready = !options.contains('u');
    config.public = options.contains('p');
    config.seal = match options {
        _ if options.contains('r') => Seal::Required,
        _ if options.contains('f') => Seal::Off,
        _ => Seal::Auto,
    };
    let mut authority = Authority::new(config);
    authority.set_vouching(!options.contains('v'));
    let mut session = Session {
        authority,
        now: START,
        code: String::new(),
        pair: String::new(),
        grant: String::new(),
        claimed: HashMap::new(),
        issued: HashMap::new(),
        proofs: 0,
    };
    for line in lines.take(STEPS) {
        session.step(line);
        session.check();
    }
});
