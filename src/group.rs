//! Group chat model and helpers.
//!
//! Groups are local address-book entries: a stable ID (`NL-GRP-<16 hex>`), a
//! display name and the NL-IDs of the members. There is no server and no
//! invitation protocol in v2.1.0 — members join by ID and every peer keeps
//! its own member list. A group message is fanned out by the sender as one
//! individually encrypted (per-session ChaCha20-Poly1305) message per member,
//! so the existing end-to-end security properties are unchanged.

use std::collections::HashSet;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::types::{Config, Contact};

/// Maximum number of members per group.
pub const MAX_MEMBERS: usize = 50;

/// A group chat definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub creator: String,
    pub members: HashSet<String>,
    /// Unix timestamp (seconds) of creation.
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub id: String,
    pub name: String,
    pub creator: String,
    pub members: Vec<String>,
    pub contacts: Vec<Contact>,
}

pub fn encode_snapshot(snapshot: &GroupSnapshot) -> Result<String> {
    Ok(hex::encode(toml::to_string(snapshot)?))
}

pub fn decode_snapshot(encoded: &str) -> Result<GroupSnapshot> {
    let bytes = hex::decode(encoded)?;
    Ok(toml::from_str(std::str::from_utf8(&bytes)?)?)
}

pub fn snapshot(config: &Config, group_id: &str, self_contact: Contact) -> Result<GroupSnapshot> {
    let group = config
        .groups
        .get(group_id)
        .ok_or_else(|| anyhow!("Group {} not found", group_id))?;
    let mut members: Vec<String> = group.members.iter().cloned().collect();
    members.sort();

    let mut contacts = Vec::with_capacity(members.len());
    for member in &members {
        if member == &config.nl_id {
            contacts.push(self_contact.clone());
        } else {
            contacts.push(
                config.contacts.get(member).cloned().ok_or_else(|| {
                    anyhow!("Missing contact details for group member {}", member)
                })?,
            );
        }
    }

    Ok(GroupSnapshot {
        id: group.id.clone(),
        name: group.name.clone(),
        creator: group.creator.clone(),
        members,
        contacts,
    })
}

impl Group {
    /// Create a fresh group with a random `NL-GRP-<16 hex>` ID. The creator
    /// is automatically the first member.
    pub fn new(name: &str, creator: &str) -> Result<Self> {
        validate_group_name(name)?;
        Ok(Self::with_id(generate_group_id(), name, creator))
    }

    /// Build a group with a known ID (used when joining by ID).
    pub fn with_id(id: String, name: &str, creator: &str) -> Self {
        Self {
            id,
            name: name.to_string(),
            creator: creator.to_string(),
            members: HashSet::from([creator.to_string()]),
            created_at: unix_now(),
        }
    }

    /// Name shown in prompts and message prefixes; falls back to the ID when
    /// the group was joined without a name.
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Random `NL-GRP-<16 hex chars>` identifier (8 random bytes, hex encoded).
pub fn generate_group_id() -> String {
    use rand::Rng;
    let bytes: [u8; 8] = rand::thread_rng().gen();
    format!("NL-GRP-{}", hex::encode(bytes).to_uppercase())
}

/// Group names: 1-64 chars after trimming (letters, numbers, spaces,
/// hyphens, underscores).
pub fn validate_group_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Group name cannot be empty"));
    }
    if trimmed.len() > 64 {
        return Err(anyhow!("Group name too long (max 64 characters)"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '_')
    {
        return Err(anyhow!(
            "Group name may only contain letters, numbers, spaces, hyphens and underscores"
        ));
    }
    Ok(())
}

/// Group IDs: `NL-GRP-` followed by exactly 16 hex characters.
pub fn validate_group_id(id: &str) -> Result<()> {
    let rest = id
        .strip_prefix("NL-GRP-")
        .ok_or_else(|| anyhow!("Invalid group ID format. Must start with 'NL-GRP-'"))?;
    if rest.len() != 16 || hex::decode(rest).map(|b| b.len()) != Ok(8) {
        return Err(anyhow!(
            "Invalid group ID format. Expected NL-GRP-<16 hex characters>"
        ));
    }
    Ok(())
}

// ============================ config operations ============================

/// Create a group owned by `creator` and store it in the config.
pub fn create(config: &mut Config, name: &str, creator: &str) -> Result<Group> {
    let group = Group::new(name, creator)?;
    config.groups.insert(group.id.clone(), group.clone());
    Ok(group)
}

/// A group ID is not a membership credential; joining requires an invitation.
pub fn join(
    _config: &mut Config,
    group_id: &str,
    _name: Option<&str>,
    _self_id: &str,
) -> Result<String> {
    validate_group_id(group_id)?;
    Err(anyhow!(
        "A group ID alone cannot add you to {}. Ask the creator to invite your saved contact.",
        group_id
    ))
}

/// Leave a group. The group is removed locally if its creator leaves or if
/// this was its last member.
pub fn leave(config: &mut Config, group_id: &str, self_id: &str) -> Result<bool> {
    let removed = {
        let group = config
            .groups
            .get_mut(group_id)
            .ok_or_else(|| anyhow!("Group {} not found", group_id))?;
        if group.creator == self_id {
            true
        } else {
            group.members.remove(self_id);
            group.members.is_empty()
        }
    };
    if removed {
        config.groups.remove(group_id);
    }
    Ok(removed)
}

/// Add a contact (by NL-ID) to a local group so the sender knows whom to fan
/// messages out to.
pub fn add_member(config: &mut Config, group_id: &str, member: &str) -> Result<()> {
    let group = config
        .groups
        .get_mut(group_id)
        .ok_or_else(|| anyhow!("Group {} not found", group_id))?;
    ensure_member_slot(group, member)?;
    if !group.members.insert(member.to_string()) {
        return Err(anyhow!(
            "{} is already a member of {}",
            member,
            group.display_name()
        ));
    }
    Ok(())
}

/// Apply a roster received from a member of a group.
pub fn apply_snapshot(config: &mut Config, snapshot: &GroupSnapshot, self_id: &str) -> Result<()> {
    validate_group_id(&snapshot.id)?;
    validate_group_name(&snapshot.name)?;
    if snapshot.members.len() > MAX_MEMBERS {
        return Err(anyhow!("Group is full (max {} members)", MAX_MEMBERS));
    }
    if !snapshot.members.contains(&snapshot.creator) {
        return Err(anyhow!("Group roster does not include its creator"));
    }

    if let Some(existing) = config.groups.get(&snapshot.id) {
        if existing.creator != snapshot.creator {
            return Err(anyhow!("Group creator does not match the saved group"));
        }
    }

    {
        let group = config
            .groups
            .entry(snapshot.id.clone())
            .or_insert_with(|| Group {
                id: snapshot.id.clone(),
                name: snapshot.name.clone(),
                creator: snapshot.creator.clone(),
                members: HashSet::new(),
                created_at: unix_now(),
            });
        group.members.extend(snapshot.members.iter().cloned());
        group.members.insert(self_id.to_string());
    }

    for contact in &snapshot.contacts {
        if contact.nl_id == self_id
            || (!snapshot.members.contains(&contact.nl_id) && contact.nl_id != snapshot.creator)
        {
            continue;
        }
        let alias_conflict = config
            .contacts
            .values()
            .any(|existing| existing.nl_id != contact.nl_id && existing.alias == contact.alias);
        let mut contact = contact.clone();
        if alias_conflict {
            let suffix: String = contact
                .nl_id
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            contact.alias = format!("{}-{}", contact.alias, suffix);
        }
        config.contacts.insert(contact.nl_id.clone(), contact);
    }
    Ok(())
}

fn ensure_member_slot(group: &Group, member: &str) -> Result<()> {
    if !group.members.contains(member) && group.members.len() >= MAX_MEMBERS {
        return Err(anyhow!(
            "Group {} is full (max {} members)",
            group.display_name(),
            MAX_MEMBERS
        ));
    }
    Ok(())
}

// ============================ message framing ============================

/// Wrap a chat message for group delivery: `[GRP:<id>] <text>`.
pub fn frame_message(group_id: &str, text: &str) -> String {
    format!("[GRP:{}] {}", group_id, text)
}

/// Parse a group-framed message into `(group_id, content)`. Group IDs are
/// pure hex, so the first `]` reliably terminates the ID.
pub fn parse_frame(text: &str) -> Option<(String, &str)> {
    let rest = text.strip_prefix("[GRP:")?;
    let end = rest.find(']')?;
    let group_id = &rest[..end];
    if group_id.is_empty() {
        return None;
    }
    let content = rest[end + 1..].trim_start_matches(' ');
    Some((group_id.to_string(), content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const SELF: &str = "NL-AAAA-BBBB-CCCC-DDDD";
    const PEER: &str = "NL-1111-2222-3333-4444";

    fn fresh_config() -> Config {
        Config {
            nl_id: SELF.to_string(),
            display_name: "tester".to_string(),
            private_key_encrypted: Vec::new(),
            public_key: Vec::new(),
            tor_address: None,
            download_dir: None,
            contacts: HashMap::new(),
            theme: crate::theme::Theme::default(),
            groups: HashMap::new(),
        }
    }

    #[test]
    fn group_id_format_is_prefix_plus_16_hex() {
        let id = generate_group_id();
        assert!(id.starts_with("NL-GRP-"));
        let rest = &id["NL-GRP-".len()..];
        assert_eq!(rest.len(), 16);
        assert!(hex::decode(rest).is_ok());
        assert!(validate_group_id(&id).is_ok());
    }

    #[test]
    fn rejects_malformed_group_ids() {
        assert!(validate_group_id("NL-GRP-123").is_err());
        assert!(validate_group_id("NL-GRP-ZZZZAAAA12345678").is_err());
        assert!(validate_group_id("GRP-AAAA1234567890AB").is_err());
        assert!(validate_group_id("NL-GRP-AAAA1234567890ABX").is_err());
    }

    #[test]
    fn validates_group_names() {
        assert!(validate_group_name("My Group").is_ok());
        assert!(validate_group_name(&"g".repeat(64)).is_ok());
        assert!(validate_group_name("   ").is_err());
        assert!(validate_group_name("").is_err());
        assert!(validate_group_name(&"g".repeat(65)).is_err());
        assert!(validate_group_name("bad!name").is_err());
    }

    #[test]
    fn create_adds_creator_as_first_member() {
        let mut config = fresh_config();
        let group = create(&mut config, "Test Group", SELF).unwrap();
        assert!(group.members.contains(SELF));
        assert_eq!(group.creator, SELF);
        assert!(config.groups.contains_key(&group.id));
    }

    #[test]
    fn join_existing_group_requires_invitation() {
        let mut config = fresh_config();
        let group = create(&mut config, "Test Group", SELF).unwrap();
        assert!(join(&mut config, &group.id, Some("Other Name"), PEER).is_err());
        assert_eq!(config.groups.get(&group.id).unwrap().members.len(), 1);
    }

    #[test]
    fn join_unknown_group_does_not_create_local_placeholder() {
        let mut config = fresh_config();
        let id = "NL-GRP-AAAA1234567890AB";
        assert!(join(&mut config, id, None, SELF).is_err());
        assert!(!config.groups.contains_key(id));
    }

    #[test]
    fn applying_invitation_snapshot_adds_self_and_member_contacts() {
        let mut config = fresh_config();
        let snapshot = GroupSnapshot {
            id: "NL-GRP-AAAA1234567890AB".to_string(),
            name: "Team".to_string(),
            creator: SELF.to_string(),
            members: vec![SELF.to_string()],
            contacts: vec![Contact {
                nl_id: SELF.to_string(),
                alias: "creator".to_string(),
                tor_address: "creator.onion:4444".to_string(),
                public_key: vec![1; 32],
            }],
        };
        let encoded = encode_snapshot(&snapshot).unwrap();
        let decoded = decode_snapshot(&encoded).unwrap();
        assert_eq!(decoded.id, snapshot.id);

        apply_snapshot(&mut config, &decoded, PEER).unwrap();
        let joined = config.groups.get(&snapshot.id).unwrap();
        assert!(joined.members.contains(SELF));
        assert!(joined.members.contains(PEER));
        assert_eq!(config.contacts.get(SELF).unwrap().alias, "creator");
    }

    #[test]
    fn leave_removes_group_when_last_member() {
        let mut config = fresh_config();
        let group = create(&mut config, "Solo", SELF).unwrap();
        let removed = leave(&mut config, &group.id, SELF).unwrap();
        assert!(removed, "last member leaving removes the group");
        assert!(!config.groups.contains_key(&group.id));
    }

    #[test]
    fn leave_keeps_group_while_members_remain() {
        let mut config = fresh_config();
        let group = create(&mut config, "Duo", SELF).unwrap();
        add_member(&mut config, &group.id, PEER).unwrap();
        let removed = leave(&mut config, &group.id, PEER).unwrap();
        assert!(!removed);
        assert!(config.groups.get(&group.id).unwrap().members.contains(SELF));
        assert!(!config.groups.get(&group.id).unwrap().members.contains(PEER));
    }

    #[test]
    fn creator_leaving_removes_group() {
        let mut config = fresh_config();
        let group = create(&mut config, "Duo", SELF).unwrap();
        add_member(&mut config, &group.id, PEER).unwrap();
        assert!(leave(&mut config, &group.id, SELF).unwrap());
        assert!(!config.groups.contains_key(&group.id));
    }

    #[test]
    fn leave_unknown_group_errors() {
        let mut config = fresh_config();
        assert!(leave(&mut config, "NL-GRP-AAAA1234567890AB", SELF).is_err());
    }

    #[test]
    fn add_member_enforces_dupes_and_cap() {
        let mut config = fresh_config();
        let group = create(&mut config, "Cap", SELF).unwrap();
        assert!(add_member(&mut config, &group.id, PEER).is_ok());
        assert!(
            add_member(&mut config, &group.id, PEER).is_err(),
            "duplicate member"
        );
        // Fill up to the cap.
        for i in 0..(MAX_MEMBERS - 2) {
            let id = format!("NL-FILL-{:04}", i);
            add_member(&mut config, &group.id, &id).unwrap();
        }
        assert_eq!(
            config.groups.get(&group.id).unwrap().members.len(),
            MAX_MEMBERS
        );
        assert!(
            add_member(&mut config, &group.id, "NL-OVER-9999").is_err(),
            "cap enforced"
        );
        assert!(
            add_member(&mut config, "NL-GRP-AAAA1234567890AB", PEER).is_err(),
            "unknown group"
        );
    }

    #[test]
    fn frame_round_trip() {
        let id = "NL-GRP-AAAA1234567890AB";
        let framed = frame_message(id, "hello everyone, how are you?");
        let (gid, content) = parse_frame(&framed).unwrap();
        assert_eq!(gid, id);
        assert_eq!(content, "hello everyone, how are you?");
        // Content that itself looks like a group frame still round-trips.
        let nested = frame_message(id, "[GRP:XX] not really");
        let (gid2, content2) = parse_frame(&nested).unwrap();
        assert_eq!(gid2, id);
        assert_eq!(content2, "[GRP:XX] not really");
        assert!(parse_frame("not a group frame").is_none());
        assert!(parse_frame("[GRP:] empty id").is_none());
    }
}
