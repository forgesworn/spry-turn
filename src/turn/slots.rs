//! Generation-tagged slot tables for relay sockets and stream connections,
//! and the allocation store with its per-credential count.
//!
//! Readiness tokens are assigned here and index these tables directly. No
//! value a client supplies is ever used as a slot index.
use super::{Allocation, Client, Connection};
use mio::Token;
use std::collections::HashMap;

/// Generation-tagged slots for internally assigned readiness tokens. Client
/// addresses still use a keyed map; no untrusted input is used as a slot index.
#[cfg(feature = "direct-index")]
#[derive(Default)]
pub(super) struct RelaySlots {
    pub(super) entries: Vec<(Token, Option<(Client, usize)>)>,
    free: Vec<usize>,
}

#[cfg(feature = "direct-index")]
impl RelaySlots {
    pub(super) const BITS: usize = usize::BITS as usize / 2;
    pub(super) const MASK: usize = (1usize << Self::BITS) - 1;

    pub(super) fn reserve(&mut self, client: Client) -> Token {
        let index = if let Some(index) = self.free.pop() {
            self.entries[index].0.0 = self.entries[index].0.0.wrapping_add(1usize << Self::BITS);
            index
        } else {
            let index = self.entries.len();
            self.entries.push((Token((index + 1) << 2), None));
            index
        };
        self.entries[index].1 = Some((client, usize::MAX));
        self.entries[index].0
    }

    pub(super) fn attach(&mut self, token: Token, alloc_slot: usize) {
        if let Some(index) = Self::index(token) {
            if let Some(entry) = self.entries.get_mut(index) {
                if entry.0 == Token(token.0 & !2) {
                    if let Some((_, slot)) = &mut entry.1 {
                        *slot = alloc_slot;
                    }
                }
            }
        }
    }

    pub(super) fn index(token: Token) -> Option<usize> {
        if token.0 & 1 != 0 {
            return None;
        }
        ((token.0 & Self::MASK) >> 2).checked_sub(1)
    }

    #[cfg(test)]
    pub(super) fn get(&self, token: &Token) -> Option<&Client> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        slot.1.as_ref().map(|(client, _)| client)
    }

    pub(super) fn get_slot(&self, token: &Token) -> Option<(Client, usize)> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        slot.1
    }

    pub(super) fn remove(&mut self, token: &Token) -> Option<Client> {
        let index = Self::index(*token)?;
        let slot = self.entries.get_mut(index)?;
        if slot.0 != Token(token.0 & !2) {
            return None;
        }
        let (client, _) = slot.1.take()?;
        self.free.push(index);
        Some(client)
    }
}

/// Generation-tagged connection slots whose tokens use low bits `0b11`,
/// disjoint from listeners, waker, relay tokens (`...00`), and connected UDP
/// tokens (`...10`).
#[derive(Default)]
pub(super) struct ConnectionSlots {
    entries: Vec<(Token, Option<Connection>)>,
    free: Vec<usize>,
    len: usize,
}

impl ConnectionSlots {
    pub(super) const BITS: usize = usize::BITS as usize / 2;
    pub(super) const MASK: usize = (1usize << Self::BITS) - 1;

    pub(super) fn reserve(&mut self) -> Token {
        let index = if let Some(index) = self.free.pop() {
            self.entries[index].0.0 = self.entries[index].0.0.wrapping_add(1usize << Self::BITS);
            index
        } else {
            let index = self.entries.len();
            self.entries.push((Token(((index + 1) << 2) | 3), None));
            index
        };
        self.entries[index].0
    }

    pub(super) fn cancel(&mut self, token: Token) {
        if let Some(index) = Self::index(token) {
            if let Some(slot) = self.entries.get_mut(index) {
                if slot.0 == token && slot.1.is_none() {
                    self.free.push(index);
                }
            }
        }
    }

    pub(super) fn fill(&mut self, token: Token, conn: Connection) {
        let index = Self::index(token).expect("reserved connection slot");
        let slot = &mut self.entries[index];
        debug_assert!(slot.0 == token && slot.1.is_none());
        slot.1 = Some(conn);
        self.len += 1;
    }

    pub(super) fn index(token: Token) -> Option<usize> {
        if token.0 & 3 != 3 {
            return None;
        }
        ((token.0 & Self::MASK) >> 2).checked_sub(1)
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn contains_key(&self, token: &Token) -> bool {
        self.get(token).is_some()
    }

    pub(super) fn get(&self, token: &Token) -> Option<&Connection> {
        let slot = self.entries.get(Self::index(*token)?)?;
        if slot.0 != *token {
            return None;
        }
        slot.1.as_ref()
    }

    pub(super) fn get_mut(&mut self, token: &Token) -> Option<&mut Connection> {
        let slot = self.entries.get_mut(Self::index(*token)?)?;
        if slot.0 != *token {
            return None;
        }
        slot.1.as_mut()
    }

    pub(super) fn remove(&mut self, token: &Token) -> Option<Connection> {
        let index = Self::index(*token)?;
        let slot = self.entries.get_mut(index)?;
        if slot.0 != *token {
            return None;
        }
        let conn = slot.1.take()?;
        self.len -= 1;
        self.free.push(index);
        Some(conn)
    }

    #[cfg(test)]
    pub(super) fn keys(&self) -> impl Iterator<Item = &Token> {
        self.entries
            .iter()
            .filter_map(|(token, conn)| conn.as_ref().map(|_| token))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Token, &Connection)> {
        self.entries
            .iter()
            .filter_map(|(token, conn)| conn.as_ref().map(|conn| (token, conn)))
    }

    #[cfg(test)]
    pub(super) fn values(&self) -> impl Iterator<Item = &Connection> {
        self.entries.iter().filter_map(|(_, conn)| conn.as_ref())
    }

    #[cfg(test)]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Connection> {
        self.entries
            .iter_mut()
            .filter_map(|(_, conn)| conn.as_mut())
    }
}

#[cfg(test)]
impl std::ops::Index<&Token> for ConnectionSlots {
    type Output = Connection;

    fn index(&self, token: &Token) -> &Self::Output {
        self.get(token).expect("connection token present")
    }
}

/// Slot-backed allocation table preserving fast client lookup while letting
/// readiness dispatchers index directly by slot without hashing.
#[derive(Default)]
pub(super) struct AllocationStore {
    slots: Vec<Option<(Client, Allocation)>>,
    free: Vec<usize>,
    by_client: HashMap<Client, usize>,
    /// Live allocations per username, so a quota check does not scan them.
    pub(super) by_user: HashMap<String, usize>,
    len: usize,
}

impl AllocationStore {
    pub(super) fn insert_with_slot(
        &mut self,
        client: Client,
        allocation: Allocation,
    ) -> (usize, Option<Allocation>) {
        *self.by_user.entry(allocation.username.clone()).or_default() += 1;
        if let Some(&slot) = self.by_client.get(&client) {
            let old = self.slots[slot]
                .replace((client, allocation))
                .map(|(_, a)| a);
            if let Some(old) = &old {
                self.release_user(&old.username);
            }
            return (slot, old);
        }
        let slot = if let Some(slot) = self.free.pop() {
            self.slots[slot] = Some((client, allocation));
            slot
        } else {
            let slot = self.slots.len();
            self.slots.push(Some((client, allocation)));
            slot
        };
        self.by_client.insert(client, slot);
        self.len += 1;
        (slot, None)
    }

    #[cfg(test)]
    pub(super) fn insert(&mut self, client: Client, allocation: Allocation) -> Option<Allocation> {
        self.insert_with_slot(client, allocation).1
    }

    pub(super) fn remove(&mut self, client: &Client) -> Option<Allocation> {
        let slot = self.by_client.remove(client)?;
        let (_, allocation) = self.slots[slot].take()?;
        self.len -= 1;
        self.free.push(slot);
        self.release_user(&allocation.username);
        Some(allocation)
    }

    pub(super) fn release_user(&mut self, username: &str) {
        if let Some(count) = self.by_user.get_mut(username) {
            *count -= 1;
            if *count == 0 {
                self.by_user.remove(username);
            }
        }
    }

    /// Live allocations made with `username`.
    pub(super) fn user_count(&self, username: &str) -> usize {
        self.by_user.get(username).copied().unwrap_or(0)
    }

    pub(super) fn slot_of(&self, client: &Client) -> Option<usize> {
        self.by_client.get(client).copied()
    }

    pub(super) fn get_slot_for_mut(
        &mut self,
        slot: usize,
        client: Client,
    ) -> Option<&mut Allocation> {
        let entry = self.slots.get_mut(slot)?.as_mut()?;
        if entry.0 != client {
            return None;
        }
        Some(&mut entry.1)
    }

    pub(super) fn get(&self, client: &Client) -> Option<&Allocation> {
        let slot = *self.by_client.get(client)?;
        self.slots[slot].as_ref().map(|(_, allocation)| allocation)
    }

    pub(super) fn get_mut(&mut self, client: &Client) -> Option<&mut Allocation> {
        let slot = *self.by_client.get(client)?;
        self.slots[slot].as_mut().map(|(_, allocation)| allocation)
    }

    pub(super) fn contains_key(&self, client: &Client) -> bool {
        self.by_client.contains_key(client)
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Client, &Allocation)> {
        self.slots.iter().filter_map(|entry| {
            entry
                .as_ref()
                .map(|(client, allocation)| (client, allocation))
        })
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Allocation> {
        self.slots
            .iter_mut()
            .filter_map(|entry| entry.as_mut().map(|(_, allocation)| allocation))
    }
}

#[cfg(test)]
impl std::ops::Index<&Client> for AllocationStore {
    type Output = Allocation;

    fn index(&self, client: &Client) -> &Self::Output {
        self.get(client).expect("allocation client present")
    }
}
