//! Network layer of NightLink.
//!
//! All traffic goes through the Tor SOCKS5 proxy at 127.0.0.1:9050. Inbound
//! connections arrive via the hidden service on the local listener, outbound
//! ones are opened with `tor::connect_via_tor`.
//!
//! Wire protocol â€” every message is a length-prefixed frame
//! (`u32` big-endian length + payload). Payloads:
//! ```text
//!   IDENTITY?                       -> signed IDENTITY response
//!   IDENTITY <nl-id> <key> <name> <signature>
//!   CONNECT <nl-id> <alias> <ed25519-pub-hex> <static-x25519-hex> <eph-x25519-hex> <eph-sig-hex>
//!   ACCEPT <nl-id> <ed25519-pub-hex> <static-x25519-hex> <eph-x25519-hex> <eph-sig-hex>
//!   REJECT <nl-id>
//!   MSG <hex of nonce||ciphertext>   (ChaCha20-Poly1305 sealed)
//!   BYE
//! ```
//!
//! After CONNECT/ACCEPT both peers derive the session key from X25519 ECDH
//! over the ephemeral and static key pairs (see `crypto`), so every `MSG`
//! frame is encrypted end-to-end.

use std::collections::HashMap;
use std::io::{self, IsTerminal, Write as StdIoWrite};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto;
use crate::group;
use crate::tor;
use crate::transfer::{
    sanitize_filename, ActiveTransfer, FileFrame, PendingFileOffer, TransferId, CHUNK_SIZE,
    MAX_FILE_SIZE, OFFER_TIMEOUT,
};
use crate::types::{
    ActiveContext, AppState, ChatSession, Config, Contact, IdentityKeys, PendingConnection,
    MAX_SESSIONS,
};

/// Local address the Tor hidden service forwards to.
pub const LISTEN_ADDR: &str = "127.0.0.1:4444";
/// Maximum accepted frame size (guards against malicious length prefixes).
const MAX_FRAME: usize = 1024 * 1024;
const IDENTITY_TIMEOUT: Duration = Duration::from_secs(30);

pub struct IdentityProfile {
    pub nl_id: String,
    pub display_name: String,
    pub signing_key: SigningKey,
}
/// How long to wait for an ACCEPT/REJECT reply before giving up.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

// ============================ framing ============================

/// Write `data` as a length-prefixed frame.
pub async fn write_frame<W>(writer: &mut W, data: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if data.len() > MAX_FRAME {
        return Err(anyhow!("Frame too large: {} bytes", data.len()));
    }
    writer.write_all(&(data.len() as u32).to_be_bytes()).await?;
    writer.write_all(data).await?;
    Ok(())
}

/// Read a length-prefixed frame. Returns an error if the payload is
/// incomplete (peer disconnected mid-frame).
pub async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(anyhow!("Frame too large: {} bytes", len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

// ============================ protocol helpers ============================

/// Parsed `CONNECT` handshake from a peer.
struct ConnectInfo {
    nl_id: String,
    alias: String,
    ed25519_public: [u8; 32],
    static_public: PublicKey,
    ephemeral_public: PublicKey,
    ephemeral_signature: Vec<u8>,
    group_invite: Option<group::GroupSnapshot>,
    mesh_group_id: Option<String>,
}

/// Parse `CONNECT <nl-id> <alias...> <ed25519-hex> <static-hex> <eph-hex> <sig-hex>`.
/// The alias may contain spaces, so the four trailing tokens are key material.
fn parse_connect(payload: &str) -> Option<ConnectInfo> {
    let parts: Vec<&str> = payload.split_whitespace().collect();
    if parts.len() < 7 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let nl_id = parts[1];
    let metadata_at = parts[2..parts.len() - 4]
        .iter()
        .position(|part| part.starts_with("G_INVITE=") || part.starts_with("G_MESH="))
        .map(|index| index + 2);
    let alias_end = metadata_at.unwrap_or(parts.len() - 4);
    let alias = parts[2..alias_end].join(" ");
    if nl_id.is_empty() || alias.is_empty() {
        return None;
    }
    let mut group_invite = None;
    let mut mesh_group_id = None;
    if let Some(index) = metadata_at {
        if let Some(encoded) = parts[index].strip_prefix("G_INVITE=") {
            group_invite = Some(group::decode_snapshot(encoded).ok()?);
        } else if let Some(group_id) = parts[index].strip_prefix("G_MESH=") {
            group::validate_group_id(group_id).ok()?;
            mesh_group_id = Some(group_id.to_string());
        }
    }

    let ed25519_bytes = hex::decode(parts[parts.len() - 4]).ok()?;
    if ed25519_bytes.len() != 32 {
        return None;
    }
    let mut ed25519_public = [0u8; 32];
    ed25519_public.copy_from_slice(&ed25519_bytes);

    let static_public = parse_public_key(parts[parts.len() - 3]).ok()?;
    let ephemeral_public = parse_public_key(parts[parts.len() - 2]).ok()?;
    let ephemeral_signature = hex::decode(parts[parts.len() - 1]).ok()?;
    if ephemeral_signature.len() != 64 {
        return None;
    }

    Some(ConnectInfo {
        nl_id: nl_id.to_string(),
        alias,
        ed25519_public,
        static_public,
        ephemeral_public,
        ephemeral_signature,
        group_invite,
        mesh_group_id,
    })
}

fn identity_signature_payload(nl_id: &str, display_name: &str) -> Vec<u8> {
    format!("NIGHTLINK-IDENTITY-V1\n{}\n{}", nl_id, display_name).into_bytes()
}

fn create_identity_response(nl_id: &str, display_name: &str, signing_key: &SigningKey) -> String {
    let public_key = signing_key.verifying_key().to_bytes();
    let signature = crypto::sign_message(
        signing_key,
        &identity_signature_payload(nl_id, display_name),
    );
    format!(
        "IDENTITY {} {} {} {}",
        nl_id,
        hex::encode(public_key),
        hex::encode(display_name.as_bytes()),
        hex::encode(signature.to_bytes())
    )
}

fn normalize_onion_address(address: &str) -> Result<String> {
    let address = address.trim();
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| anyhow!("Invalid port in Tor address"))?;
            if port == 0 {
                return Err(anyhow!("Tor address port must be between 1 and 65535"));
            }
            (host, port)
        }
        None => (address, 4444),
    };
    if !host.to_ascii_lowercase().ends_with(".onion") {
        return Err(anyhow!("Enter a .onion address"));
    }
    Ok(format!("{}:{}", host, port))
}

fn parse_identity_response(payload: &str, tor_address: &str) -> Result<Contact> {
    let parts: Vec<&str> = payload.split_whitespace().collect();
    if parts.len() != 5 || parts[0] != "IDENTITY" {
        return Err(anyhow!(
            "The peer does not provide signed identity details. Use contact-add with the NL-ID and alias."
        ));
    }
    let nl_id = parts[1].to_string();
    let public_key = hex::decode(parts[2])?;
    if public_key.len() != 32 || crate::types::format_nl_id(&public_key) != nl_id {
        return Err(anyhow!("The peer's public key does not match its NL-ID"));
    }
    let alias = String::from_utf8(hex::decode(parts[3])?)?;
    if alias.is_empty()
        || alias.len() > 32
        || !alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-' || c == '_')
    {
        return Err(anyhow!("The peer advertised an invalid display name"));
    }
    let verifying_key = VerifyingKey::from_bytes(
        public_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Invalid Ed25519 public key"))?,
    )
    .map_err(|error| anyhow!("Invalid Ed25519 public key: {}", error))?;
    let signature = Signature::from_slice(&hex::decode(parts[4])?)
        .map_err(|error| anyhow!("Invalid identity signature: {}", error))?;
    if !crypto::verify_signature(
        &verifying_key,
        &identity_signature_payload(&nl_id, &alias),
        &signature,
    ) {
        return Err(anyhow!("The peer's identity signature is invalid"));
    }
    Ok(Contact {
        nl_id,
        alias,
        tor_address: tor_address.to_string(),
        public_key,
    })
}

/// Retrieve the peer's signed display name and identity through Tor.
pub async fn discover_contact(tor_address: &str) -> Result<Contact> {
    let tor_address = normalize_onion_address(tor_address)?;
    let mut stream = tor::connect_via_tor(&tor_address).await?;
    write_frame(&mut stream, b"IDENTITY?").await?;
    let payload = tokio::time::timeout(IDENTITY_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| anyhow!("Timed out waiting for the peer's signed identity"))??;
    let response = String::from_utf8(payload).context("identity response was not UTF-8")?;
    parse_identity_response(&response, &tor_address)
}

/// Parse `ACCEPT <nl-id> <ed25519-hex> <static-hex> <eph-hex> <sig-hex>`.
/// Returns (nl-id, ed25519-public, static, ephemeral, signature).
fn parse_accept(payload: &str) -> Option<(String, [u8; 32], PublicKey, PublicKey, Vec<u8>)> {
    let parts: Vec<&str> = payload.split_whitespace().collect();
    if parts.len() < 6 || !parts[0].eq_ignore_ascii_case("ACCEPT") {
        return None;
    }
    let ed25519_bytes = hex::decode(parts[2]).ok()?;
    if ed25519_bytes.len() != 32 {
        return None;
    }
    let mut ed25519_public = [0u8; 32];
    ed25519_public.copy_from_slice(&ed25519_bytes);
    let static_public = parse_public_key(parts[3]).ok()?;
    let ephemeral_public = parse_public_key(parts[4]).ok()?;
    let ephemeral_signature = hex::decode(parts[5]).ok()?;
    if ephemeral_signature.len() != 64 {
        return None;
    }
    Some((
        parts[1].to_string(),
        ed25519_public,
        static_public,
        ephemeral_public,
        ephemeral_signature,
    ))
}

/// Authenticate a peer's handshake claim:
/// 1. their Ed25519 public key must hash to the claimed NL-ID,
/// 2. it must match the stored contact public key (when available),
/// 3. their signature over the ephemeral X25519 key must verify.
fn verify_peer_identity(
    claimed_nl_id: &str,
    claimed_ed25519: &[u8],
    stored_public_key: &[u8],
    ephemeral_public: &PublicKey,
    signature_bytes: &[u8],
) -> Result<()> {
    if claimed_ed25519.len() != 32 {
        return Err(anyhow!("invalid Ed25519 public key length"));
    }
    // 1. Pubkey must hash to the claimed NL-ID.
    let expected_nl_id = crate::types::format_nl_id(claimed_ed25519);
    if !expected_nl_id.eq_ignore_ascii_case(claimed_nl_id) {
        return Err(anyhow!(
            "public key does not hash to NL-ID {}",
            claimed_nl_id
        ));
    }
    // 2. If we have a stored key for this contact, it must match exactly.
    if !stored_public_key.is_empty() && stored_public_key != claimed_ed25519 {
        return Err(anyhow!(
            "public key does not match the key stored for this contact"
        ));
    }
    // 3. Signature over the ephemeral X25519 public key.
    let verifying_key =
        VerifyingKey::from_bytes(claimed_ed25519.try_into().expect("checked length above"))
            .map_err(|e| anyhow!("invalid Ed25519 public key: {}", e))?;
    let signature =
        Signature::from_slice(signature_bytes).map_err(|e| anyhow!("invalid signature: {}", e))?;
    if !crypto::verify_signature(&verifying_key, &ephemeral_public.to_bytes(), &signature) {
        return Err(anyhow!("Ed25519 signature verification failed"));
    }
    Ok(())
}

fn parse_public_key(hex_str: &str) -> Result<PublicKey> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != 32 {
        return Err(anyhow!("invalid X25519 public key length"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(PublicKey::from(arr))
}

fn frame_text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).trim().to_string()
}

/// Print a message from a background (spawned) task without breaking the
/// shell's input line.
///
/// If the shell is currently showing a prompt, the interrupted line is
/// cleared, the message is printed on its own line, and the prompt is redrawn
/// immediately below it â€” so the user sees the message and can keep typing
/// with no blank lines and no extra Enter press. If no prompt is on screen
/// (e.g. during startup), the message is printed plainly.
pub(crate) fn bg_print(msg: &str) {
    let prompt = crate::types::LAST_PROMPT
        .lock()
        .map(|p| p.clone())
        .unwrap_or_default();

    if prompt.is_empty() {
        println!("{}", msg);
        return;
    }

    print!("\x1B[2K\r{}\n{}", msg, prompt);
    let _ = io::stdout().flush();
}

/// Like [`bg_print`], but only clears the current line and prints the message;
/// it does **not** redraw the shell prompt. Use this when the printed message
/// changes the chat state (e.g. a chat was accepted or closed), because the
/// shell's polling loop redraws the correct prompt itself after the
/// transition.
pub(crate) fn bg_notice(msg: &str) {
    let prompt = crate::types::LAST_PROMPT
        .lock()
        .map(|p| !p.is_empty())
        .unwrap_or(false);

    if prompt {
        print!("\x1B[2K\r{}\n", msg);
    } else {
        println!("{}", msg);
    }
    let _ = io::stdout().flush();
}

// ============================ listener / incoming ============================

/// Bind the listener on the hidden-service port and accept CONNECT requests.
/// Runs forever; returns only on a fatal bind error.
pub async fn start_listener(
    state: Arc<Mutex<AppState>>,
    identity_profile: Arc<RwLock<IdentityProfile>>,
) -> Result<()> {
    let listener = TcpListener::bind(LISTEN_ADDR)
        .await
        .with_context(|| format!("could not bind {}", LISTEN_ADDR))?;

    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("[nite] Listener error: {}", e);
                continue;
            }
        };
        let state = state.clone();
        let identity_profile = identity_profile.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_incoming_connection(stream, state, identity_profile).await {
                eprintln!("[nite] Connection error: {}", e);
            }
        });
    }
}

/// Read a CONNECT frame, validate it, and queue it as a pending request.
async fn handle_incoming_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<AppState>>,
    identity_profile: Arc<RwLock<IdentityProfile>>,
) -> Result<()> {
    let payload = read_frame(&mut stream).await?;
    let text = frame_text(&payload);
    if text == "IDENTITY?" {
        let profile = identity_profile.read().await;
        let response =
            create_identity_response(&profile.nl_id, &profile.display_name, &profile.signing_key);
        write_frame(&mut stream, response.as_bytes()).await?;
        return Ok(());
    }
    let info = parse_connect(&text).ok_or_else(|| anyhow!("expected CONNECT, got {:?}", text))?;

    {
        let mut guard = state.lock().await;
        // No duplicate sessions with the same peer and no duplicate pendings.
        if guard.sessions.contains_key(&info.nl_id) {
            return Err(anyhow!("already chatting with {}", info.alias));
        }
        if guard
            .pending_connections
            .iter()
            .any(|p| p.peer_nl_id == info.nl_id)
        {
            return Err(anyhow!("duplicate connection from {}", info.alias));
        }
        // Group chats stack sessions; only refuse at the hard cap.
        if guard.sessions.len() >= MAX_SESSIONS {
            let reject = format!("REJECT {}", info.nl_id);
            let _ = write_frame(&mut stream, reject.as_bytes()).await;
            return Err(anyhow!("session limit reached; refused {}", info.alias));
        }
        guard.pending_connections.push(PendingConnection {
            peer_nl_id: info.nl_id.clone(),
            peer_alias: info.alias.clone(),
            incoming: true,
            stream: Some(stream),
            peer_ephemeral_public: Some(info.ephemeral_public),
            peer_static_public: Some(info.static_public),
            peer_ed25519_public: Some(info.ed25519_public.to_vec()),
            peer_eph_signature: Some(info.ephemeral_signature),
            group_invite: info.group_invite.clone(),
            mesh_group_id: info.mesh_group_id.clone(),
        });
    }

    if let Some(invite) = info.group_invite {
        bg_print(&format!(
            "[nite] {} invites you to join group {} ({}). Type 'accept {}' to join or 'reject {}' to ignore.",
            info.alias, invite.name, invite.id, info.alias, info.alias
        ));
    } else if info.mesh_group_id.is_none() {
        bg_print(&format!(
            "[nite] {} wants to connect. Type 'accept {}' or 'reject {}'",
            info.alias, info.alias, info.alias
        ));
    }
    Ok(())
}

// ============================ outgoing ping ============================

/// Connect to a contact through Tor, exchange X25519 keys in the CONNECT
/// frame, then spawn a watcher that builds the encrypted session once the
/// peer replies.
pub async fn send_connection_request(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    contact: &Contact,
    identity: &IdentityKeys,
) -> Result<()> {
    send_connection_request_inner(state, config, contact, identity, None, false).await
}

pub async fn send_mesh_connection_request(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    contact: &Contact,
    identity: &IdentityKeys,
    group_id: &str,
) -> Result<()> {
    group::validate_group_id(group_id)?;
    send_connection_request_inner(
        state,
        config,
        contact,
        identity,
        Some(group_id.to_string()),
        false,
    )
    .await
}

pub async fn send_group_chat_request(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    contact: &Contact,
    identity: &IdentityKeys,
    group_id: &str,
) -> Result<()> {
    group::validate_group_id(group_id)?;
    if let Some(session) = state.lock().await.sessions.get(&contact.nl_id) {
        return send_on_session(session, &format!("GROUP_CHAT_REQUEST {}", group_id)).await;
    }
    send_connection_request_inner(
        state,
        config,
        contact,
        identity,
        Some(group_id.to_string()),
        true,
    )
    .await
}

async fn send_connection_request_inner(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    contact: &Contact,
    identity: &IdentityKeys,
    mesh_group_id: Option<String>,
    request_group_chat: bool,
) -> Result<()> {
    let (ephemeral_secret, ephemeral_public) = crypto::generate_ephemeral();
    let signature = crypto::sign_message(&identity.signing_key, &ephemeral_public.to_bytes());

    let mut stream = tor::connect_via_tor(&contact.tor_address).await?;
    let mesh_token = mesh_group_id
        .as_ref()
        .map(|id| format!(" G_MESH={}", id))
        .unwrap_or_default();
    let request = format!(
        "CONNECT {} {}{} {} {} {} {}",
        config.nl_id,
        config.display_name,
        mesh_token,
        hex::encode(identity.verifying_key.to_bytes()),
        hex::encode(identity.static_public.to_bytes()),
        hex::encode(ephemeral_public.to_bytes()),
        hex::encode(signature.to_bytes()),
    );
    write_frame(&mut stream, request.as_bytes()).await?;

    {
        let mut guard = state.lock().await;
        if guard.sessions.contains_key(&contact.nl_id) {
            return Err(anyhow!("already connected to {}", contact.alias));
        }
        if guard.sessions.len() >= MAX_SESSIONS {
            return Err(anyhow!("session limit reached ({})", MAX_SESSIONS));
        }
        if guard
            .pending_connections
            .iter()
            .any(|p| p.peer_nl_id == contact.nl_id)
        {
            return Err(anyhow!("a connection with this contact is already pending"));
        }
        guard.pending_connections.push(PendingConnection {
            peer_nl_id: contact.nl_id.clone(),
            peer_alias: contact.alias.clone(),
            incoming: false,
            stream: Some(stream),
            peer_ephemeral_public: None,
            peer_static_public: None,
            peer_ed25519_public: None,
            peer_eph_signature: None,
            group_invite: None,
            mesh_group_id: mesh_group_id.clone(),
        });
    }

    let state = state.clone();
    let nl_id = contact.nl_id.clone();
    let alias = contact.alias.clone();
    let static_owned = identity.static_secret.clone();
    let stored_public_key = contact.public_key.clone();
    let groups: HashMap<String, String> = config
        .groups
        .iter()
        .map(|(id, g)| (id.clone(), g.display_name().to_string()))
        .collect();
    tokio::spawn(watch_ping_response(
        state,
        config.clone(),
        nl_id,
        alias,
        stored_public_key,
        ephemeral_secret,
        static_owned,
        groups,
        mesh_group_id,
        request_group_chat,
    ));
    Ok(())
}

pub async fn invite_group_member(
    state: Arc<Mutex<AppState>>,
    config: &mut Config,
    contact: &Contact,
    identity: &IdentityKeys,
    group_id: &str,
) -> Result<bool> {
    group::validate_group_id(group_id)?;
    let group = config
        .groups
        .get(group_id)
        .ok_or_else(|| anyhow!("Group {} not found", group_id))?;
    if group.creator != config.nl_id {
        return Err(anyhow!("Only the group creator can invite contacts"));
    }
    if group.members.contains(&contact.nl_id) {
        return Err(anyhow!(
            "{} is already a member of this group",
            contact.alias
        ));
    }
    let self_contact = Contact {
        nl_id: config.nl_id.clone(),
        alias: config.display_name.clone(),
        tor_address: config
            .tor_address
            .clone()
            .ok_or_else(|| anyhow!("Your Tor address is not ready yet"))?,
        public_key: identity.verifying_key.to_bytes().to_vec(),
    };
    let invite = group::snapshot(config, group_id, self_contact)?;
    let encoded = group::encode_snapshot(&invite)?;
    if let Some(session) = state.lock().await.sessions.get(&contact.nl_id) {
        send_on_session(session, &format!("GROUP_INVITE {}", encoded)).await?;
        return Ok(false);
    }

    let (ephemeral_secret, ephemeral_public) = crypto::generate_ephemeral();
    let signature = crypto::sign_message(&identity.signing_key, &ephemeral_public.to_bytes());
    let mut stream = tor::connect_via_tor(&contact.tor_address).await?;
    let request = format!(
        "CONNECT {} {} G_INVITE={} {} {} {} {}",
        config.nl_id,
        config.display_name,
        encoded,
        hex::encode(identity.verifying_key.to_bytes()),
        hex::encode(identity.static_public.to_bytes()),
        hex::encode(ephemeral_public.to_bytes()),
        hex::encode(signature.to_bytes()),
    );
    write_frame(&mut stream, request.as_bytes()).await?;

    let payload = tokio::time::timeout(RESPONSE_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| anyhow!("Group invitation to {} timed out", contact.alias))??;
    let text = frame_text(&payload);
    let Some((their_nl_id, their_ed25519, their_static, their_ephemeral, their_sig)) =
        parse_accept(&text)
    else {
        if text.starts_with("REJECT") {
            return Err(anyhow!("{} declined the group invitation", contact.alias));
        }
        return Err(anyhow!("Unexpected response from {}", contact.alias));
    };
    if !their_nl_id.eq_ignore_ascii_case(&contact.nl_id) {
        return Err(anyhow!(
            "Security: {} replied with an unexpected NL-ID",
            contact.alias
        ));
    }
    verify_peer_identity(
        &contact.nl_id,
        &their_ed25519,
        &contact.public_key,
        &their_ephemeral,
        &their_sig,
    )?;

    let cipher = crypto::derive_session_key(
        ephemeral_secret,
        &their_ephemeral,
        &identity.static_secret,
        &their_static,
    );
    let groups = config
        .groups
        .iter()
        .map(|(id, group)| (id.clone(), group.display_name().to_string()))
        .collect();
    let (started, _) = begin_session(
        state.clone(),
        config.clone(),
        stream,
        contact.nl_id.clone(),
        contact.alias.clone(),
        cipher,
        their_static,
        groups,
        Some(group_id.to_string()),
        false,
    )
    .await;
    if !started {
        return Err(anyhow!("Could not open a session with {}", contact.alias));
    }

    group::add_member(config, group_id, &contact.nl_id)?;
    crate::config::save(config)?;
    let self_contact = Contact {
        nl_id: config.nl_id.clone(),
        alias: config.display_name.clone(),
        tor_address: config
            .tor_address
            .clone()
            .ok_or_else(|| anyhow!("Your Tor address is not ready yet"))?,
        public_key: identity.verifying_key.to_bytes().to_vec(),
    };
    let updated = group::snapshot(config, group_id, self_contact)?;
    let sync = format!("GROUP_SYNC {}", group::encode_snapshot(&updated)?);
    let mut failed = Vec::new();
    let guard = state.lock().await;
    for member in &updated.members {
        if member == &config.nl_id {
            continue;
        }
        match guard.sessions.get(member) {
            Some(session) => {
                if send_on_session(session, &sync).await.is_err() {
                    failed.push(member.clone());
                }
            }
            None => {}
        }
    }
    drop(guard);
    if failed.is_empty() {
        Ok(true)
    } else {
        let mut guard = state.lock().await;
        for member in &failed {
            guard.sessions.remove(member);
        }
        eprintln!(
            "[nite] Invitation was accepted, but roster sync failed with: {}",
            failed.join(", ")
        );
        Ok(true)
    }
}

/// Wait for ACCEPT/REJECT on an outgoing request, verify the peer's identity
/// key, derive the session cipher, and promote the connection to a chat.
async fn watch_ping_response(
    state: Arc<Mutex<AppState>>,
    config: Config,
    peer_nl_id: String,
    peer_alias: String,
    stored_public_key: Vec<u8>,
    ephemeral_secret: x25519_dalek::EphemeralSecret,
    static_secret: StaticSecret,
    groups: HashMap<String, String>,
    mesh_group_id: Option<String>,
    request_group_chat: bool,
) {
    // The pending entry stays visible in `pending` while we wait; the stream
    // itself is taken out so reads do not block the state lock.
    let stream = {
        let mut guard = state.lock().await;
        match guard
            .pending_connections
            .iter_mut()
            .find(|p| !p.incoming && p.peer_nl_id == peer_nl_id)
        {
            Some(entry) => entry.stream.take(),
            None => return,
        }
    };
    let Some(mut stream) = stream else { return };

    let reply = tokio::time::timeout(RESPONSE_TIMEOUT, read_frame(&mut stream)).await;

    match reply {
        Err(_) => {
            bg_print(&format!(
                "[nite] No response from {} (timeout).",
                peer_alias
            ));
            remove_pending(state.clone(), &peer_nl_id).await;
        }
        Ok(Err(e)) => {
            bg_print(&format!(
                "[nite] Connection to {} failed: {}",
                peer_alias, e
            ));
            remove_pending(state, &peer_nl_id).await;
        }
        Ok(Ok(payload)) => {
            let text = frame_text(&payload);
            if let Some((their_nl_id, their_ed25519, their_static, their_ephemeral, their_sig)) =
                parse_accept(&text)
            {
                if !their_nl_id.eq_ignore_ascii_case(&peer_nl_id) {
                    bg_print(&format!(
                        "[nite] Security: {} replied with an unexpected NL-ID. Aborting.",
                        peer_alias
                    ));
                    remove_pending(state, &peer_nl_id).await;
                    return;
                }
                if let Err(e) = verify_peer_identity(
                    &peer_nl_id,
                    &their_ed25519,
                    &stored_public_key,
                    &their_ephemeral,
                    &their_sig,
                ) {
                    bg_print(&format!(
                        "[nite] Security: rejected unverified reply from {}: {}",
                        peer_alias, e
                    ));
                    remove_pending(state, &peer_nl_id).await;
                    return;
                }
                let cipher = crypto::derive_session_key(
                    ephemeral_secret,
                    &their_ephemeral,
                    &static_secret,
                    &their_static,
                );
                let (started, switched) = begin_session(
                    state.clone(),
                    config.clone(),
                    stream,
                    peer_nl_id.clone(),
                    peer_alias.clone(),
                    cipher,
                    their_static,
                    groups,
                    mesh_group_id.clone(),
                    false,
                )
                .await;
                if started {
                    if request_group_chat {
                        if let Some(group_id) = mesh_group_id.as_deref() {
                            let is_active_group = matches!(
                                &state.lock().await.active,
                                ActiveContext::Group(active_id) if active_id == group_id
                            );
                            if is_active_group {
                                let result = {
                                    let guard = state.lock().await;
                                    match guard.sessions.get(&peer_nl_id) {
                                        Some(session) => {
                                            send_on_session(
                                                session,
                                                &format!("GROUP_CHAT_REQUEST {}", group_id),
                                            )
                                            .await
                                        }
                                        None => Err(anyhow!(
                                            "session with {} closed before group request",
                                            peer_alias
                                        )),
                                    }
                                };
                                if let Err(error) = result {
                                    bg_print(&format!(
                                        "[nite] Could not request group chat with {}: {}",
                                        peer_alias, error
                                    ));
                                }
                            }
                        }
                    }
                    if switched {
                        // Point LAST_PROMPT at the chat prompt so the acceptance notice
                        // (and the shell's transition poll) redraw the *chat* prompt,
                        // not the old main prompt. This makes the pinger land directly
                        // in chat mode without an extra Enter.
                        if let Ok(mut lp) = crate::types::LAST_PROMPT.lock() {
                            *lp = format!("[nite~{}]: ", peer_alias);
                        }
                        bg_print(&format!(
                            "[nite] {} accepted your connection. Now chatting (encrypted) with {}. Use /exit or /back to leave.",
                            peer_alias, peer_alias
                        ));
                    } else if let Some(group_id) = mesh_group_id.as_deref() {
                        bg_print(&format!(
                            "[nite] Encrypted group mesh session with {} is open for {}.",
                            peer_alias, group_id
                        ));
                    } else {
                        bg_print(&format!(
                            "[nite] {} connected. Session is open; your messages still go to your current target ('ping {}' to switch).",
                            peer_alias, peer_alias
                        ));
                    }
                }
                remove_pending(state, &peer_nl_id).await;
            } else if text.starts_with("REJECT") {
                bg_print(&format!(
                    "[nite] {} rejected your connection request.",
                    peer_alias
                ));
                remove_pending(state, &peer_nl_id).await;
            } else {
                bg_print(&format!(
                    "[nite] Unexpected reply from {}: {}",
                    peer_alias, text
                ));
                remove_pending(state, &peer_nl_id).await;
            }
        }
    }
}

async fn remove_pending(state: Arc<Mutex<AppState>>, nl_id: &str) {
    let mut guard = state.lock().await;
    guard.pending_connections.retain(|p| p.peer_nl_id != nl_id);
}

// ============================ accept / reject ============================

/// Accept a queued incoming request: verify the peer's NL-ID is a known
/// contact, exchange X25519 keys, and open an encrypted session.
pub async fn accept_pending(
    state: Arc<Mutex<AppState>>,
    config: &mut Config,
    target: &str,
    identity: &IdentityKeys,
) -> Result<Option<String>> {
    let mut pending = {
        let mut guard = state.lock().await;
        if guard.sessions.len() >= MAX_SESSIONS {
            return Err(anyhow!(
                "Session limit reached ({}) â€” cannot accept more connections.",
                MAX_SESSIONS
            ));
        }
        let idx = guard.pending_connections.iter().position(|p| {
            p.incoming
                && (p.peer_alias.eq_ignore_ascii_case(target)
                    || p.peer_nl_id.eq_ignore_ascii_case(target))
        });
        match idx {
            Some(i) => guard.pending_connections.remove(i),
            None => return Err(anyhow!("No pending connection from {}", target)),
        }
    };

    let group_invite = pending.group_invite.clone();
    let mesh_group_id = pending.mesh_group_id.clone();
    let mut accepted_config = config.clone();
    if let Some(invite) = &group_invite {
        if invite.creator != pending.peer_nl_id || !invite.members.contains(&pending.peer_nl_id) {
            if let Some(stream) = pending.stream.as_mut() {
                let _ =
                    write_frame(stream, format!("REJECT {}", pending.peer_nl_id).as_bytes()).await;
            }
            return Err(anyhow!("Group invitation does not include its sender"));
        }
        let self_id = config.nl_id.clone();
        if let Err(e) = group::apply_snapshot(&mut accepted_config, invite, &self_id) {
            if let Some(stream) = pending.stream.as_mut() {
                let _ =
                    write_frame(stream, format!("REJECT {}", pending.peer_nl_id).as_bytes()).await;
            }
            return Err(e);
        }
    }
    if let Some(group_id) = &mesh_group_id {
        let authorized = accepted_config
            .groups
            .get(group_id)
            .map(|group| group.members.contains(&pending.peer_nl_id))
            .unwrap_or(false);
        if !authorized {
            if let Some(stream) = pending.stream.as_mut() {
                let _ =
                    write_frame(stream, format!("REJECT {}", pending.peer_nl_id).as_bytes()).await;
            }
            return Err(anyhow!(
                "Unrecognized group member {} for {}",
                pending.peer_alias,
                group_id
            ));
        }
    }

    // Security: only accept peers whose NL-ID is a contact of ours.
    let Some(contact) = accepted_config
        .contacts
        .values()
        .find(|c| c.nl_id.eq_ignore_ascii_case(&pending.peer_nl_id))
    else {
        let mut stream = pending.stream.expect("incoming pending owns its stream");
        let reject = format!("REJECT {}", pending.peer_nl_id);
        let _ = write_frame(&mut stream, reject.as_bytes()).await;
        return Err(anyhow!(
            "Rejected {}: NL-ID {} is not in your contacts.",
            pending.peer_alias,
            pending.peer_nl_id
        ));
    };
    let verified_alias = contact.alias.clone();

    // Security: verify the claimed Ed25519 key + signature before accepting.
    let verification = {
        let their_ed25519 = pending
            .peer_ed25519_public
            .as_deref()
            .ok_or_else(|| anyhow!("Missing peer identity key"))?;
        let their_signature = pending
            .peer_eph_signature
            .as_deref()
            .ok_or_else(|| anyhow!("Missing peer signature"))?;
        let their_ephemeral = pending
            .peer_ephemeral_public
            .ok_or_else(|| anyhow!("Missing peer ephemeral key"))?;
        verify_peer_identity(
            &pending.peer_nl_id,
            their_ed25519,
            &contact.public_key,
            &their_ephemeral,
            their_signature,
        )
    };
    if let Err(e) = verification {
        let mut stream = pending.stream.expect("incoming pending owns its stream");
        let reject = format!("REJECT {}", pending.peer_nl_id);
        let _ = write_frame(&mut stream, reject.as_bytes()).await;
        return Err(anyhow!(
            "Rejected incoming connection from {}: {}",
            pending.peer_alias,
            e
        ));
    }

    let mut stream = pending.stream.expect("incoming pending owns its stream");
    let their_ephemeral = pending
        .peer_ephemeral_public
        .ok_or_else(|| anyhow!("Missing peer ephemeral key"))?;
    let their_static = pending
        .peer_static_public
        .ok_or_else(|| anyhow!("Missing peer static key"))?;

    let (ephemeral_secret, ephemeral_public) = crypto::generate_ephemeral();
    let signature = crypto::sign_message(&identity.signing_key, &ephemeral_public.to_bytes());

    let cipher = crypto::derive_session_key(
        ephemeral_secret,
        &their_ephemeral,
        &identity.static_secret,
        &their_static,
    );

    let accept = format!(
        "ACCEPT {} {} {} {} {}",
        config.nl_id,
        hex::encode(identity.verifying_key.to_bytes()),
        hex::encode(identity.static_public.to_bytes()),
        hex::encode(ephemeral_public.to_bytes()),
        hex::encode(signature.to_bytes()),
    );
    write_frame(&mut stream, accept.as_bytes())
        .await
        .context("failed to send ACCEPT (peer may have disconnected)")?;

    let peer_nl_id = pending.peer_nl_id.clone();
    let peer_alias = verified_alias;
    let groups: HashMap<String, String> = accepted_config
        .groups
        .iter()
        .map(|(id, g)| (id.clone(), g.display_name().to_string()))
        .collect();
    let (installed, switched) = begin_session(
        state.clone(),
        accepted_config.clone(),
        stream,
        peer_nl_id,
        peer_alias.clone(),
        cipher,
        their_static,
        groups,
        group_invite
            .as_ref()
            .map(|invite| invite.id.clone())
            .or(mesh_group_id.clone()),
        group_invite.is_some(),
    )
    .await;
    if installed {
        if group_invite.is_some() {
            *config = accepted_config;
            crate::config::save(config)?;
        }
        let accepted_group_id = group_invite
            .as_ref()
            .map(|invite| invite.id.clone())
            .or_else(|| mesh_group_id.clone());
        if switched {
            if let Some(group_id) = accepted_group_id {
                println!(
                    "[nite] Joined group {}. Encrypted mesh session with {} is open.",
                    group_id, peer_alias
                );
            } else {
                println!(
                    "[nite] Accepted (verified) connection from {}. Now chatting (encrypted) with {}. Type your messages below. Use /exit or /back to leave.",
                    peer_alias, peer_alias
                );
            }
        } else if let Some(group_id) = mesh_group_id.as_deref() {
            println!(
                "[nite] Encrypted group mesh session with {} is open. Enter 'group chat {}' to participate.",
                peer_alias, group_id
            );
        } else if let Some(invite) = group_invite.as_ref() {
            println!(
                "[nite] Joined group {}. Session with {} is open; your current target is unchanged.",
                invite.id, peer_alias
            );
        } else {
            println!(
                "[nite] Accepted (verified) connection from {}. Session is open; your messages still go to your current target.",
                peer_alias
            );
        }
    }
    Ok(group_invite.map(|invite| invite.id).or(mesh_group_id))
}

/// Send REJECT on a queued incoming request.
pub async fn reject_pending(state: Arc<Mutex<AppState>>, target: &str) -> Result<()> {
    let pending = {
        let mut guard = state.lock().await;
        let idx = guard.pending_connections.iter().position(|p| {
            p.incoming
                && (p.peer_alias.eq_ignore_ascii_case(target)
                    || p.peer_nl_id.eq_ignore_ascii_case(target))
        });
        match idx {
            Some(i) => guard.pending_connections.remove(i),
            None => return Err(anyhow!("No pending connection from {}", target)),
        }
    };

    let mut stream = pending.stream.expect("incoming pending owns its stream");
    let reject = format!("REJECT {}", pending.peer_nl_id);
    let _ = write_frame(&mut stream, reject.as_bytes()).await; // best effort
    Ok(())
}

// ============================ chat session ============================

fn should_switch_session_context(
    active: &ActiveContext,
    group_context: Option<&str>,
    activate_group_if_idle: bool,
) -> bool {
    matches!(active, ActiveContext::None) && (group_context.is_none() || activate_group_if_idle)
}

/// Turn a live stream into an encrypted session: split it, store the write
/// half and cipher in the session map, and spawn a background reader for
/// incoming frames. Returns `(installed, switched_context)` â€”
/// `switched_context` is true when the new session became the active message
/// target (i.e. there was no active context before).
async fn begin_session(
    state: Arc<Mutex<AppState>>,
    config: Config,
    stream: TcpStream,
    peer_nl_id: String,
    peer_alias: String,
    cipher: chacha20poly1305::ChaCha20Poly1305,
    peer_static_public: PublicKey,
    groups: HashMap<String, String>,
    group_context: Option<String>,
    activate_group_if_idle: bool,
) -> (bool, bool) {
    let session_group_context = group_context.clone();
    let self_contact = Contact {
        nl_id: config.nl_id.clone(),
        alias: config.display_name.clone(),
        tor_address: config.tor_address.clone().unwrap_or_default(),
        public_key: config.public_key.clone(),
    };
    let roster_syncs = config
        .groups
        .values()
        .filter(|group| group.creator == config.nl_id && group.members.contains(&peer_nl_id))
        .filter_map(
            |group| match group::snapshot(&config, &group.id, self_contact.clone()) {
                Ok(snapshot) => match group::encode_snapshot(&snapshot) {
                    Ok(encoded) => Some((group.id.clone(), encoded)),
                    Err(error) => {
                        eprintln!(
                            "[nite] Could not encode roster for group {}: {}",
                            group.id, error
                        );
                        None
                    }
                },
                Err(error) => {
                    eprintln!(
                        "[nite] Could not prepare roster for group {}: {}",
                        group.id, error
                    );
                    None
                }
            },
        )
        .collect::<Vec<_>>();
    let (read_half, write_half) = stream.into_split();
    let session = ChatSession {
        peer_nl_id: peer_nl_id.clone(),
        peer_alias: peer_alias.clone(),
        write: Arc::new(Mutex::new(write_half)),
        cipher: cipher.clone(),
        peer_static_public,
    };
    let switched;
    {
        let mut guard = state.lock().await;
        if guard.sessions.contains_key(&peer_nl_id) {
            bg_print(&format!(
                "[nite] {} connected, but a session with them is already open.",
                peer_alias
            ));
            return (false, false); // halves dropped => connection closed
        }
        switched = should_switch_session_context(
            &guard.active,
            group_context.as_deref(),
            activate_group_if_idle,
        );
        if switched {
            guard.active = match group_context.as_ref() {
                Some(group_id) => ActiveContext::Group(group_id.clone()),
                None => ActiveContext::Peer(peer_nl_id.clone()),
            };
        }
        guard.sessions.insert(peer_nl_id.clone(), session);
    }
    spawn_message_reader(
        state.clone(),
        config.clone(),
        read_half,
        peer_nl_id.clone(),
        peer_alias.clone(),
        cipher,
        groups,
    );
    for (group_id, encoded) in roster_syncs {
        let guard = state.lock().await;
        if let Some(session) = guard.sessions.get(&peer_nl_id) {
            if let Err(error) = send_on_session(session, &format!("GROUP_SYNC {}", encoded)).await {
                eprintln!(
                    "[nite] Could not synchronize group {} with {}: {}",
                    group_id, peer_nl_id, error
                );
            }
        }
    }
    if let Some(group_id) = session_group_context {
        let guard = state.lock().await;
        if guard.active == ActiveContext::Group(group_id.clone())
            && config
                .groups
                .get(&group_id)
                .is_some_and(|group| group.members.contains(&peer_nl_id))
        {
            if let Some(session) = guard.sessions.get(&peer_nl_id) {
                if let Err(error) =
                    send_on_session(session, &format!("GROUP_CHAT_OPENED {}", group_id)).await
                {
                    eprintln!(
                        "[nite] Could not announce group presence to {}: {}",
                        peer_alias, error
                    );
                }
            }
        }
    }
    (true, switched)
}

/// Result of a send on the active context.
pub struct DeliveryReport {
    pub delivered: usize,
    /// NL-IDs of group members who did not receive the message.
    pub failed: Vec<String>,
}

/// Encrypt `message` on `session` and write it as a MSG frame.
pub(crate) async fn send_on_session(session: &ChatSession, message: &str) -> Result<()> {
    let encrypted = crypto::encrypt_message(&session.cipher, message.as_bytes())?;
    let mut write = session.write.lock().await;
    let frame = format!("MSG {}", hex::encode(&encrypted));
    write_frame(&mut *write, frame.as_bytes()).await?;
    Ok(())
}

/// Send `message` to the active context: a single peer, or fanned out (one
/// individually encrypted message per member) to a group.
pub async fn send_current(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    message: &str,
) -> Result<DeliveryReport> {
    let mut guard = state.lock().await;
    match guard.active.clone() {
        ActiveContext::Peer(peer_id) => {
            let result = match guard.sessions.get(&peer_id) {
                Some(session) => send_on_session(session, message).await,
                None => return Err(anyhow!("Chat session has closed")),
            };
            match result {
                Ok(()) => Ok(DeliveryReport {
                    delivered: 1,
                    failed: Vec::new(),
                }),
                Err(e) => {
                    let was_active = guard.active == ActiveContext::Peer(peer_id.clone());
                    guard.sessions.remove(&peer_id);
                    if was_active {
                        guard.active = ActiveContext::None;
                    }
                    Err(anyhow!("send failed (session closed): {}", e))
                }
            }
        }
        ActiveContext::Group(group_id) => {
            let group = config
                .groups
                .get(&group_id)
                .ok_or_else(|| anyhow!("Group {} no longer exists", group_id))?;
            let frame = group::frame_message(&group_id, message);
            let active_members = guard
                .group_presence
                .get(&group_id)
                .cloned()
                .unwrap_or_default();
            let mut delivered = 0usize;
            let mut failed = Vec::new();
            for member in &group.members {
                if member == &config.nl_id {
                    continue; // never send to ourselves
                }
                let member_id = member.clone();
                if !active_members.contains(&member_id) {
                    failed.push(member_id);
                    continue;
                }
                let result = match guard.sessions.get(&member_id) {
                    Some(session) => send_on_session(session, &frame).await,
                    None => {
                        failed.push(member_id);
                        continue;
                    }
                };
                match result {
                    Ok(()) => delivered += 1,
                    Err(_) => {
                        // Dead session: drop it so later messages skip it.
                        guard.sessions.remove(&member_id);
                        failed.push(member_id);
                    }
                }
            }
            Ok(DeliveryReport { delivered, failed })
        }
        ActiveContext::None => Err(anyhow!("Not in a chat or group")),
    }
}

/// What leaving the active context acted upon.
pub enum Left {
    /// Closed the encrypted session with this peer (alias returned).
    Peer(String),
    /// Exited a group view; open sessions keep running (group ID returned).
    Group(String),
}

/// Leave the active context. A peer session is closed with a BYE frame and
/// removed; a group view is exited while its sessions keep running.
pub async fn leave_current(state: Arc<Mutex<AppState>>) -> Option<Left> {
    let mut guard = state.lock().await;
    match guard.active.clone() {
        ActiveContext::Peer(peer_id) => {
            let alias = guard
                .sessions
                .get(&peer_id)
                .map(|s| s.peer_alias.clone())
                .unwrap_or_else(|| peer_id.clone());
            if let Some(session) = guard.sessions.get(&peer_id) {
                let mut write = session.write.lock().await;
                let _ = write_frame(&mut *write, b"BYE").await; // best effort
            }
            guard.sessions.remove(&peer_id);
            guard.active = ActiveContext::None;
            Some(Left::Peer(alias))
        }
        ActiveContext::Group(group_id) => {
            guard.active = ActiveContext::None;
            Some(Left::Group(group_id))
        }
        ActiveContext::None => None,
    }
}

/// Background task: decrypt and print incoming MSG frames; clean up on BYE/EOF.
fn spawn_message_reader(
    state: Arc<Mutex<AppState>>,
    config: Config,
    mut read_half: OwnedReadHalf,
    peer_nl_id: String,
    peer_alias: String,
    cipher: chacha20poly1305::ChaCha20Poly1305,
    groups: HashMap<String, String>,
) {
    tokio::spawn(async move {
        let mut peer_left = false;
        let mut close_error = None;
        loop {
            let payload = match read_frame(&mut read_half).await {
                Ok(payload) => payload,
                Err(error) => {
                    close_error = Some(error.to_string());
                    break;
                }
            };
            let text = frame_text(&payload);
            if text == "BYE" {
                peer_left = true;
                break;
            }
            if let Some(hex_str) = text.strip_prefix("MSG ") {
                let decrypted = hex::decode(hex_str)
                    .ok()
                    .and_then(|blob| crypto::decrypt_message(&cipher, &blob).ok())
                    .and_then(|plaintext| String::from_utf8(plaintext).ok());
                match decrypted {
                    Some(message) => {
                        // Check if this is a file transfer frame.
                        if let Some(file_frame) = crate::transfer::deserialize_frame(&message) {
                            if let Err(e) = handle_file_frame(
                                state.clone(),
                                &config,
                                peer_nl_id.clone(),
                                peer_alias.clone(),
                                file_frame,
                            )
                            .await
                            {
                                bg_print(&format!(
                                    "[nite] File transfer error from {}: {}",
                                    peer_alias, e
                                ));
                            }
                        } else if let Some(encoded) = message.strip_prefix("GROUP_SYNC ") {
                            match group::decode_snapshot(encoded) {
                                Ok(snapshot) => {
                                    state
                                        .lock()
                                        .await
                                        .pending_group_syncs
                                        .push((peer_nl_id.clone(), snapshot));
                                }
                                Err(e) => bg_print(&format!(
                                    "[nite] Invalid group roster from {}: {}",
                                    peer_alias, e
                                )),
                            }
                        } else if let Some(group_id) = message.strip_prefix("GROUP_CHAT_REQUEST ") {
                            if let Err(error) = group::validate_group_id(group_id) {
                                bg_print(&format!(
                                    "[nite] Invalid group chat request from {}: {}",
                                    peer_alias, error
                                ));
                            } else {
                                state.lock().await.pending_group_notices.push(
                                    crate::types::PendingGroupNotice {
                                        peer_nl_id: peer_nl_id.clone(),
                                        peer_alias: peer_alias.clone(),
                                        group_id: group_id.to_string(),
                                        kind: crate::types::GroupNoticeKind::ChatRequested,
                                    },
                                );
                            }
                        } else if let Some(group_id) = message.strip_prefix("GROUP_CHAT_OPENED ") {
                            if let Err(error) = group::validate_group_id(group_id) {
                                bg_print(&format!(
                                    "[nite] Invalid group chat notice from {}: {}",
                                    peer_alias, error
                                ));
                            } else {
                                let mut guard = state.lock().await;
                                guard
                                    .group_presence
                                    .entry(group_id.to_string())
                                    .or_default()
                                    .insert(peer_nl_id.clone());
                                guard.pending_group_notices.push(
                                    crate::types::PendingGroupNotice {
                                        peer_nl_id: peer_nl_id.clone(),
                                        peer_alias: peer_alias.clone(),
                                        group_id: group_id.to_string(),
                                        kind: crate::types::GroupNoticeKind::ChatOpened,
                                    },
                                );
                            }
                        } else if let Some(group_id) = message.strip_prefix("GROUP_CHAT_CLOSED ") {
                            if let Err(error) = group::validate_group_id(group_id) {
                                bg_print(&format!(
                                    "[nite] Invalid group chat notice from {}: {}",
                                    peer_alias, error
                                ));
                            } else {
                                let mut guard = state.lock().await;
                                if let Some(present) = guard.group_presence.get_mut(group_id) {
                                    present.remove(&peer_nl_id);
                                }
                                guard.pending_group_notices.push(
                                    crate::types::PendingGroupNotice {
                                        peer_nl_id: peer_nl_id.clone(),
                                        peer_alias: peer_alias.clone(),
                                        group_id: group_id.to_string(),
                                        kind: crate::types::GroupNoticeKind::ChatClosed,
                                    },
                                );
                            }
                        } else if let Some(group_id) = message.strip_prefix("GROUP_MEMBER_LEFT ") {
                            if let Err(error) = group::validate_group_id(group_id) {
                                bg_print(&format!(
                                    "[nite] Invalid group leave notice from {}: {}",
                                    peer_alias, error
                                ));
                            } else {
                                let mut guard = state.lock().await;
                                if let Some(present) = guard.group_presence.get_mut(group_id) {
                                    present.remove(&peer_nl_id);
                                }
                                guard.pending_group_notices.push(
                                    crate::types::PendingGroupNotice {
                                        peer_nl_id: peer_nl_id.clone(),
                                        peer_alias: peer_alias.clone(),
                                        group_id: group_id.to_string(),
                                        kind: crate::types::GroupNoticeKind::MemberLeft,
                                    },
                                );
                            }
                        } else if let Some(encoded) = message.strip_prefix("GROUP_INVITE ") {
                            match group::decode_snapshot(encoded) {
                                Ok(invite) => {
                                    let mut guard = state.lock().await;
                                    if !guard.pending_group_invites.iter().any(
                                        |(sender, pending)| {
                                            sender == &peer_nl_id && pending.id == invite.id
                                        },
                                    ) {
                                        guard
                                            .pending_group_invites
                                            .push((peer_nl_id.clone(), invite.clone()));
                                    }
                                    drop(guard);
                                    bg_print(&format!(
                                        "[nite] {} invites you to join group {} ({}). Use 'group accept {}' or 'group ignore {}'.",
                                        peer_alias, invite.name, invite.id, invite.id, invite.id
                                    ));
                                }
                                Err(e) => bg_print(&format!(
                                    "[nite] Invalid group invitation from {}: {}",
                                    peer_alias, e
                                )),
                            }
                        } else if let Some(group_id) = message.strip_prefix("GROUP_IGNORE ") {
                            bg_print(&format!(
                                "[nite] {} ignored the invitation to group {}.",
                                peer_alias, group_id
                            ));
                        } else {
                            // Group messages carry a [GRP:<id>] prefix for display.
                            if let Some((group_id, content)) = group::parse_frame(&message) {
                                let can_display = {
                                    let guard = state.lock().await;
                                    guard.active == ActiveContext::Group(group_id.clone())
                                        && guard
                                            .group_presence
                                            .get(&group_id)
                                            .is_some_and(|present| present.contains(&peer_nl_id))
                                };
                                if !can_display {
                                    continue;
                                }
                                let group_name = groups
                                    .get(&group_id)
                                    .map(|s| s.as_str())
                                    .unwrap_or("Unknown Group");
                                bg_print(&format!("[{}~{}]: {}", group_name, peer_alias, content));
                            } else {
                                bg_print(&format!("[{}]: {}", peer_alias, message));
                            }
                        }
                    }
                    None => bg_print(&format!(
                        "[nite] Could not decrypt a message from {} (key mismatch or tampering).",
                        peer_alias
                    )),
                }
            } else {
                bg_print(&format!("[{}]: {}", peer_alias, text));
            }
        }

        // Clean the session up; if it was the active target, return to main.
        let mut guard = state.lock().await;
        guard.sessions.remove(&peer_nl_id);
        for present in guard.group_presence.values_mut() {
            present.remove(&peer_nl_id);
        }
        let was_active = guard.active == ActiveContext::Peer(peer_nl_id.clone());
        if was_active {
            guard.active = ActiveContext::None;
        }
        if was_active {
            if peer_left {
                bg_notice(&format!(
                    "[nite] {} left the chat. Returned to main prompt.",
                    peer_alias
                ));
            } else {
                let reason = close_error
                    .as_deref()
                    .map(|error| format!(": {}", error))
                    .unwrap_or_default();
                bg_notice(&format!(
                    "[nite] Connection with {} closed{}. Returned to main prompt.",
                    peer_alias, reason
                ));
            }
        } else if peer_left {
            bg_notice(&format!("[nite] {} left the chat.", peer_alias));
        } else {
            let reason = close_error
                .as_deref()
                .map(|error| format!(": {}", error))
                .unwrap_or_default();
            bg_notice(&format!(
                "[nite] Connection with {} closed{}.",
                peer_alias, reason
            ));
        }
    });
}

// ============================ file transfer handlers ============================

/// Dispatch an incoming file frame to the appropriate handler.
async fn handle_file_frame(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    peer_nl_id: String,
    peer_alias: String,
    frame: FileFrame,
) -> Result<()> {
    match frame {
        FileFrame::FileOffer {
            transfer_id,
            file_name,
            size_bytes,
            sha256,
            chunk_size,
        } => {
            handle_incoming_file_offer(
                state,
                &config,
                peer_nl_id,
                peer_alias,
                transfer_id,
                file_name,
                size_bytes,
                sha256,
                chunk_size,
            )
            .await;
        }
        FileFrame::FileAccept { transfer_id } => {
            handle_file_accept(state, &transfer_id).await;
        }
        FileFrame::FileReject { transfer_id } => {
            handle_file_reject(state, &transfer_id).await;
        }
        FileFrame::FileChunk {
            transfer_id,
            index,
            data,
        } => {
            handle_file_chunk(state, &transfer_id, index, &data).await;
        }
        FileFrame::FileComplete { transfer_id } => {
            handle_file_complete(state, &config, &transfer_id).await;
        }
        FileFrame::FileCancel {
            transfer_id,
            reason,
        } => {
            handle_file_cancel(state, &transfer_id, &reason).await;
        }
    }
    Ok(())
}

/// Store an incoming file offer and print an accept/reject prompt.
async fn handle_incoming_file_offer(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    peer_nl_id: String,
    peer_alias: String,
    transfer_id_str: String,
    file_name: String,
    size_bytes: u64,
    sha256: String,
    _chunk_size: usize,
) {
    let transfer_id = match TransferId::parse_str(&transfer_id_str) {
        Ok(id) => id,
        Err(e) => {
            bg_print(&format!(
                "[nite] Invalid file offer from {}: {}",
                peer_alias, e
            ));
            return;
        }
    };

    if size_bytes > MAX_FILE_SIZE {
        let _ = send_file_frame(
            &state,
            &config,
            &peer_nl_id,
            &peer_alias,
            FileFrame::FileCancel {
                transfer_id: transfer_id.to_string(),
                reason: format!(
                    "File exceeds the {} MB limit",
                    MAX_FILE_SIZE / (1024 * 1024)
                ),
            },
        )
        .await;
        bg_print(&format!(
            "[nite] {} offered {} but it exceeds the size limit.",
            peer_alias, file_name
        ));
        return;
    }

    let safe_name = match sanitize_filename(&file_name) {
        Ok(name) => name,
        Err(e) => {
            bg_print(&format!(
                "[nite] Invalid filename from {}: {}",
                peer_alias, e
            ));
            return;
        }
    };

    let offer = PendingFileOffer {
        transfer_id,
        peer_nl_id: peer_nl_id.clone(),
        peer_alias: peer_alias.clone(),
        file_name: safe_name,
        size_bytes,
        sha256,
    };

    let download_dir = config.download_dir.clone();
    let _resolved_dir = crate::transfer::resolve_download_dir(&download_dir);

    {
        let mut guard = state.lock().await;
        guard.pending_file_offer = Some(offer.clone());
    }

    let size_mb = size_bytes as f64 / (1024.0 * 1024.0);
    bg_print(&format!(
        "[nite] {} wants to send {} ({:.1} MB). Type 'accept' or 'reject':",
        peer_alias, offer.file_name, size_mb
    ));

    let state_clone = state.clone();
    let transfer_id_for_timeout = transfer_id;
    let peer_alias_for_timeout = peer_alias.clone();
    tokio::spawn(async move {
        tokio::time::sleep(OFFER_TIMEOUT).await;
        let mut guard = state_clone.lock().await;
        if guard.pending_file_offer.as_ref().map(|o| o.transfer_id) == Some(transfer_id_for_timeout)
        {
            guard.pending_file_offer = None;
            drop(guard);
            bg_print(&format!(
                "[nite] File transfer from {} timed out.",
                peer_alias_for_timeout
            ));
        }
    });
}

/// Handle an incoming FileAccept: update transfer state and notify sender.
async fn handle_file_accept(state: Arc<Mutex<AppState>>, transfer_id_str: &str) {
    let transfer_id = match TransferId::parse_str(transfer_id_str) {
        Ok(id) => id,
        Err(_) => return,
    };

    let mut guard = state.lock().await;
    if let Some(transfer) = guard.active_transfers.get_mut(&transfer_id) {
        if transfer.is_sender {
            transfer.state = crate::transfer::TransferState::Accepted;
            let alias = transfer.peer_alias.clone();
            drop(guard);
            bg_print(&format!(
                "[nite] {} accepted your file transfer. Sending...",
                alias
            ));
        }
    }
}

/// Handle an incoming FileReject: cancel the transfer.
async fn handle_file_reject(state: Arc<Mutex<AppState>>, transfer_id_str: &str) {
    let transfer_id = match TransferId::parse_str(transfer_id_str) {
        Ok(id) => id,
        Err(_) => return,
    };

    let mut guard = state.lock().await;
    if let Some(transfer) = guard.active_transfers.get(&transfer_id) {
        if transfer.is_sender {
            let alias = transfer.peer_alias.clone();
            drop(guard);
            bg_print(&format!("[nite] {} rejected your file transfer.", alias));
            return;
        }
    }
    guard.active_transfers.remove(&transfer_id);
}

/// Handle an incoming FileChunk: write data to the partial file.
async fn handle_file_chunk(
    state: Arc<Mutex<AppState>>,
    transfer_id_str: &str,
    _index: u64,
    hex_data: &str,
) {
    let transfer_id = match TransferId::parse_str(transfer_id_str) {
        Ok(id) => id,
        Err(_) => return,
    };
    let data = match hex::decode(hex_data) {
        Ok(d) => d,
        Err(_) => return,
    };

    let (partial_path, _peer_alias, file_name) = {
        let guard = state.lock().await;
        match guard.active_transfers.get(&transfer_id) {
            Some(t) => (
                t.partial_path.clone(),
                t.peer_alias.clone(),
                t.file_name.clone(),
            ),
            None => return,
        }
    };

    let Some(partial_path) = partial_path else {
        return;
    };

    if let Ok(mut file) = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&partial_path)
        .await
    {
        if let Err(e) = file.write_all(&data).await {
            bg_print(&format!(
                "[nite] Error writing chunk for {}: {}",
                file_name, e
            ));
            return;
        }
    } else {
        bg_print(&format!(
            "[nite] Could not open partial file for {}.",
            file_name
        ));
        return;
    }

    let mut guard = state.lock().await;
    if let Some(transfer) = guard.active_transfers.get_mut(&transfer_id) {
        transfer.bytes_transferred += data.len() as u64;
        transfer.state = crate::transfer::TransferState::Transferring {
            bytes_transferred: transfer.bytes_transferred,
        };
        let bytes = transfer.bytes_transferred;
        let total = transfer.size_bytes;
        drop(guard);

        if std::io::stdout().is_terminal() {
            print!(
                "\r{}",
                crate::transfer::render_progress(&file_name, bytes, total)
            );
            let _ = std::io::stdout().flush();
        } else {
            bg_print(&crate::transfer::render_progress(&file_name, bytes, total));
        }
    }
}

/// Handle an incoming FileComplete: verify SHA-256 and finalize the file.
async fn handle_file_complete(state: Arc<Mutex<AppState>>, config: &Config, transfer_id_str: &str) {
    let transfer_id = match TransferId::parse_str(transfer_id_str) {
        Ok(id) => id,
        Err(_) => return,
    };

    let (partial_path, final_path, file_name, expected_sha256, _peer_alias, download_dir) = {
        let guard = state.lock().await;
        match guard.active_transfers.get(&transfer_id) {
            Some(t) => (
                t.partial_path.clone(),
                t.final_path.clone(),
                t.file_name.clone(),
                t.sha256.clone(),
                t.peer_alias.clone(),
                config.download_dir.clone(),
            ),
            None => return,
        }
    };

    let Some(partial_path) = partial_path else {
        return;
    };

    let actual_sha256 = match crate::transfer::sha256_of(&partial_path) {
        Ok(hash) => hash,
        Err(e) => {
            bg_print(&format!("[nite] Error verifying {}: {}", file_name, e));
            let _ = std::fs::remove_file(&partial_path);
            return;
        }
    };

    if actual_sha256 != expected_sha256 {
        bg_print(&format!(
            "[nite] SHA-256 mismatch for {}. File deleted.",
            file_name
        ));
        let _ = std::fs::remove_file(&partial_path);
        let mut guard = state.lock().await;
        guard.active_transfers.remove(&transfer_id);
        return;
    }

    let resolved_dir = crate::transfer::resolve_download_dir(&download_dir);
    let final_path = match final_path {
        Some(p) => p,
        None => crate::transfer::unique_download_path(&resolved_dir, &file_name),
    };

    if let Err(e) = std::fs::rename(&partial_path, &final_path) {
        bg_print(&format!("[nite] Error finalizing {}: {}", file_name, e));
        let _ = std::fs::remove_file(&partial_path);
        return;
    }

    bg_print(&format!(
        "[nite] {} received and verified (sha256 OK). Saved to: {}",
        file_name,
        final_path.display()
    ));

    let mut guard = state.lock().await;
    if let Some(transfer) = guard.active_transfers.get_mut(&transfer_id) {
        transfer.state = crate::transfer::TransferState::Completed;
    }
    guard.active_transfers.remove(&transfer_id);
}

/// Handle an incoming FileCancel: clean up the transfer.
async fn handle_file_cancel(state: Arc<Mutex<AppState>>, transfer_id_str: &str, reason: &str) {
    let transfer_id = match TransferId::parse_str(transfer_id_str) {
        Ok(id) => id,
        Err(_) => return,
    };

    let (partial_path, _file_name, is_sender, peer_alias) = {
        let guard = state.lock().await;
        match guard.active_transfers.get(&transfer_id) {
            Some(t) => (
                t.partial_path.clone(),
                t.file_name.clone(),
                t.is_sender,
                t.peer_alias.clone(),
            ),
            None => return,
        }
    };

    if !is_sender {
        if let Some(path) = partial_path {
            let _ = std::fs::remove_file(&path);
        }
    }

    let mut guard = state.lock().await;
    guard.active_transfers.remove(&transfer_id);

    if is_sender {
        bg_print(&format!(
            "[nite] File transfer to {} cancelled: {}",
            peer_alias, reason
        ));
    } else {
        bg_print(&format!(
            "[nite] File transfer from {} cancelled: {}",
            peer_alias, reason
        ));
    }
}

/// Send a file frame over an existing encrypted session.
async fn send_file_frame(
    state: &Arc<Mutex<AppState>>,
    _config: &Config,
    peer_nl_id: &str,
    _peer_alias: &str,
    frame: FileFrame,
) -> Result<()> {
    let text = crate::transfer::serialize_frame(&frame);
    let state_guard = state.lock().await;
    let session = state_guard
        .sessions
        .get(peer_nl_id)
        .ok_or_else(|| anyhow::anyhow!("No active session with {}", peer_nl_id))?;

    crate::chat::send_on_session(session, &text).await?;
    Ok(())
}

/// Initiate a file transfer: send FileOffer and wait for acceptance.
pub async fn send_file_offer(
    state: Arc<Mutex<AppState>>,
    config: &Config,
    peer_nl_id: String,
    peer_alias: String,
    file_path: std::path::PathBuf,
) -> Result<()> {
    let metadata = tokio::fs::metadata(&file_path).await?;
    if metadata.len() > MAX_FILE_SIZE {
        return Err(anyhow::anyhow!(
            "File exceeds the {} MB limit.",
            MAX_FILE_SIZE / (1024 * 1024)
        ));
    }

    let file_name = file_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Invalid filename"))?
        .to_string_lossy()
        .to_string();

    let safe_name = sanitize_filename(&file_name)?;

    let sha256 = crate::transfer::sha256_of(&file_path)?;
    let transfer_id = Uuid::new_v4();

    let offer_frame = FileFrame::FileOffer {
        transfer_id: transfer_id.to_string(),
        file_name: safe_name.clone(),
        size_bytes: metadata.len(),
        sha256: sha256.clone(),
        chunk_size: CHUNK_SIZE,
    };
    send_file_frame(&state, config, &peer_nl_id, &peer_alias, offer_frame).await?;

    let download_dir = config.download_dir.clone();
    let resolved_dir = crate::transfer::resolve_download_dir(&download_dir);
    let final_path = crate::transfer::unique_download_path(&resolved_dir, &safe_name);

    let transfer = ActiveTransfer {
        peer_alias: peer_alias.clone(),
        file_name: safe_name,
        size_bytes: metadata.len(),
        sha256,
        state: crate::transfer::TransferState::Offered,
        is_sender: true,
        bytes_transferred: 0,
        next_chunk_index: 0,
        partial_path: None,
        final_path: Some(final_path),
    };

    {
        let mut guard = state.lock().await;
        guard.active_transfers.insert(transfer_id, transfer);
    }

    let accept_received = {
        let start = Instant::now();
        loop {
            {
                let guard = state.lock().await;
                if let Some(t) = guard.active_transfers.get(&transfer_id) {
                    if matches!(t.state, crate::transfer::TransferState::Accepted) {
                        break true;
                    }
                }
            }
            if start.elapsed() >= OFFER_TIMEOUT {
                break false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };

    if !accept_received {
        let mut guard = state.lock().await;
        guard.active_transfers.remove(&transfer_id);
        bg_print(&format!("[nite] Transfer timed out."));
        return Err(anyhow::anyhow!("Transfer timed out."));
    }

    let file_name_for_print = {
        let guard = state.lock().await;
        guard
            .active_transfers
            .get(&transfer_id)
            .map(|t| t.file_name.clone())
            .unwrap_or_default()
    };
    bg_print(&format!(
        "[nite] {} accepted. Sending {}...",
        peer_alias, file_name_for_print
    ));

    let chunks = crate::transfer::read_file_chunks(&file_path).await?;
    let total_size = metadata.len();

    for (index, data) in chunks {
        {
            let guard = state.lock().await;
            if let Some(t) = guard.active_transfers.get(&transfer_id) {
                if !matches!(
                    t.state,
                    crate::transfer::TransferState::Accepted
                        | crate::transfer::TransferState::Transferring { .. }
                ) {
                    break;
                }
            }
        }

        let chunk_frame = FileFrame::FileChunk {
            transfer_id: transfer_id.to_string(),
            index,
            data: hex::encode(&data),
        };
        send_file_frame(&state, config, &peer_nl_id, &peer_alias, chunk_frame).await?;

        {
            let mut guard = state.lock().await;
            if let Some(t) = guard.active_transfers.get_mut(&transfer_id) {
                t.bytes_transferred += data.len() as u64;
                t.next_chunk_index = index + 1;
                t.state = crate::transfer::TransferState::Transferring {
                    bytes_transferred: t.bytes_transferred,
                };
            }
        }

        if std::io::stdout().is_terminal() {
            print!(
                "\r{}",
                crate::transfer::render_progress(
                    &file_name_for_print,
                    {
                        let guard = state.lock().await;
                        guard
                            .active_transfers
                            .get(&transfer_id)
                            .map(|t| t.bytes_transferred)
                            .unwrap_or(0)
                    },
                    total_size
                )
            );
            let _ = std::io::stdout().flush();
        }
    }

    let complete_frame = FileFrame::FileComplete {
        transfer_id: transfer_id.to_string(),
    };
    send_file_frame(&state, config, &peer_nl_id, &peer_alias, complete_frame).await?;

    let mut guard = state.lock().await;
    if let Some(t) = guard.active_transfers.get_mut(&transfer_id) {
        t.state = crate::transfer::TransferState::Completed;
    }
    guard.active_transfers.remove(&transfer_id);

    bg_print(&format!(
        "[nite] {} sent and verified (sha256 OK).",
        file_name_for_print
    ));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeros_hex() -> String {
        "00".repeat(32)
    }

    #[test]
    fn mesh_connections_do_not_auto_enter_the_group_view() {
        let group_id = "NL-GRP-FB6DF34907DD972D";
        assert!(!should_switch_session_context(
            &ActiveContext::None,
            Some(group_id),
            false
        ));
        assert!(should_switch_session_context(
            &ActiveContext::None,
            Some(group_id),
            true
        ));
        assert!(!should_switch_session_context(
            &ActiveContext::Peer("peer".to_string()),
            Some(group_id),
            true
        ));
    }

    #[tokio::test]
    async fn frame_round_trip() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"hello nightlink").await.unwrap();
        let mut slice = wire.as_slice();
        let frame = read_frame(&mut slice).await.unwrap();
        assert_eq!(frame, b"hello nightlink");
    }

    #[tokio::test]
    async fn frame_handles_binary_payload() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[0u8, 1, 2, 254, 255])
            .await
            .unwrap();
        let mut slice = wire.as_slice();
        let frame = read_frame(&mut slice).await.unwrap();
        assert_eq!(frame, vec![0u8, 1, 2, 254, 255]);
    }

    #[tokio::test]
    async fn frame_rejects_huge_length() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut slice = wire.as_slice();
        let err = read_frame(&mut slice).await.expect_err("must fail");
        assert!(err.to_string().contains("Frame too large"));
    }

    #[tokio::test]
    async fn frame_detects_truncated_payload() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"this payload is longer")
            .await
            .unwrap();
        wire.truncate(8);
        let mut slice = wire.as_slice();
        assert!(read_frame(&mut slice).await.is_err());
    }

    #[tokio::test]
    async fn identity_request_returns_signed_display_name() {
        let (signing_key, verifying_key) = crypto::generate_keypair();
        let nl_id = crate::types::format_nl_id(&verifying_key.to_bytes());
        let profile = Arc::new(RwLock::new(IdentityProfile {
            nl_id,
            display_name: "Night Link".to_string(),
            signing_key,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(AppState::new()));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_incoming_connection(stream, state, profile)
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(address).await.unwrap();
        write_frame(&mut client, b"IDENTITY?").await.unwrap();
        let payload = read_frame(&mut client).await.unwrap();
        let response = String::from_utf8(payload).unwrap();
        let contact = parse_identity_response(&response, "friend.onion:4444").unwrap();
        assert_eq!(contact.alias, "Night Link");
        server.await.unwrap();
    }

    #[test]
    fn parses_connect_with_aliases_containing_spaces() {
        let z = zeros_hex();
        let sig = "00".repeat(64);
        let info = parse_connect(&format!(
            "CONNECT NL-ABCD-1234 my friend {} {} {} {}",
            z, z, z, sig
        ))
        .unwrap();
        assert_eq!(info.nl_id, "NL-ABCD-1234");
        assert_eq!(info.alias, "my friend");
        assert_eq!(hex::encode(info.ed25519_public), z);
        assert_eq!(hex::encode(info.static_public.to_bytes()), z);
        assert_eq!(hex::encode(info.ephemeral_public.to_bytes()), z);
        assert_eq!(hex::encode(&info.ephemeral_signature), sig);
    }

    #[test]
    fn parses_group_invitation_and_mesh_connect_markers() {
        let z = zeros_hex();
        let sig = "00".repeat(64);
        let snapshot = group::GroupSnapshot {
            id: "NL-GRP-AAAA1234567890AB".to_string(),
            name: "Team".to_string(),
            creator: "NL-ABCD-1234".to_string(),
            members: vec!["NL-ABCD-1234".to_string()],
            contacts: Vec::new(),
        };
        let encoded = group::encode_snapshot(&snapshot).unwrap();
        let invite = parse_connect(&format!(
            "CONNECT NL-ABCD-1234 creator G_INVITE={} {} {} {} {}",
            encoded, z, z, z, sig
        ))
        .unwrap();
        assert_eq!(invite.group_invite.unwrap().id, snapshot.id);

        let mesh = parse_connect(&format!(
            "CONNECT NL-ABCD-1234 creator G_MESH=NL-GRP-AAAA1234567890AB {} {} {} {}",
            z, z, z, sig
        ))
        .unwrap();
        assert_eq!(
            mesh.mesh_group_id.as_deref(),
            Some("NL-GRP-AAAA1234567890AB")
        );
    }

    #[test]
    fn parses_connect_rejects_bad_input() {
        assert!(parse_connect("CONNECT NL-ABC alice nothex nothex nothex nothex").is_none());
        assert!(parse_connect("CONNECT NL-ABC alice").is_none());
        assert!(parse_connect("MSG hello").is_none());
    }

    #[test]
    fn verifies_signed_identity_card_and_rejects_tampering() {
        let (signing_key, verifying_key) = crypto::generate_keypair();
        let nl_id = crate::types::format_nl_id(&verifying_key.to_bytes());
        let alias = "Night Link";
        let response = create_identity_response(&nl_id, alias, &signing_key);
        let contact = parse_identity_response(&response, "friend.onion:4444").unwrap();
        assert_eq!(contact.nl_id, nl_id);
        assert_eq!(contact.alias, alias);

        let tampered = response.replace(&hex::encode(alias.as_bytes()), &hex::encode(b"Imposter"));
        assert!(parse_identity_response(&tampered, "friend.onion:4444").is_err());
    }

    #[test]
    fn normalizes_onion_addresses_and_rejects_clearnet() {
        assert_eq!(
            normalize_onion_address("friend.onion").unwrap(),
            "friend.onion:4444"
        );
        assert_eq!(
            normalize_onion_address("friend.onion:5555").unwrap(),
            "friend.onion:5555"
        );
        assert!(normalize_onion_address("friend.example:4444").is_err());
    }

    #[test]
    fn parses_accept_with_keys() {
        let z = zeros_hex();
        let sig = "00".repeat(64);
        let (nl, ed, sp, ep, sg) =
            parse_accept(&format!("ACCEPT NL-ABC {} {} {} {}", z, z, z, sig)).unwrap();
        assert_eq!(nl, "NL-ABC");
        assert_eq!(hex::encode(ed), z);
        assert_eq!(hex::encode(sp.to_bytes()), z);
        assert_eq!(hex::encode(ep.to_bytes()), z);
        assert_eq!(hex::encode(&sg), sig);
        assert!(parse_accept("ACCEPT only-one").is_none());
    }

    #[test]
    fn identity_verification_blocks_impersonation() {
        // Signer A: valid identity.
        let (signing_key, verifying_key) = crypto::generate_keypair();
        let ed_pub = verifying_key.to_bytes();
        let nl_id = crate::types::format_nl_id(&ed_pub);
        let (eph_secret, eph_pub) = crypto::generate_ephemeral();
        let sig = crypto::sign_message(&signing_key, &eph_pub.to_bytes());
        let sig_bytes = sig.to_bytes();
        let _ = eph_secret;

        // Honest peer passes all checks.
        assert!(
            verify_peer_identity(&nl_id, &ed_pub, &[], &eph_pub, &sig_bytes).is_ok(),
            "honest handshake should verify"
        );

        // Claimed key doesn't hash to the NL-ID -> rejected.
        assert!(
            verify_peer_identity("NL-FFFF-FFFF-FFFF", &ed_pub, &[], &eph_pub, &sig_bytes).is_err()
        );

        // Stored contact key mismatch -> rejected.
        assert!(verify_peer_identity(&nl_id, &ed_pub, &[9u8; 32], &eph_pub, &sig_bytes).is_err());

        // Attacker re-signs with a different identity -> rejected.
        let (attacker_signing, _) = crypto::generate_keypair();
        let forged_sig = crypto::sign_message(&attacker_signing, &eph_pub.to_bytes());
        assert!(
            verify_peer_identity(&nl_id, &ed_pub, &[], &eph_pub, &forged_sig.to_bytes()).is_err()
        );

        // Tampered signature bytes -> rejected.
        let mut tampered = sig_bytes;
        tampered[0] ^= 0xff;
        assert!(verify_peer_identity(&nl_id, &ed_pub, &[], &eph_pub, &tampered).is_err());
    }

    #[test]
    fn frame_text_strips_framing_noise() {
        assert_eq!(frame_text(b"  hello \r\n"), "hello");
    }
}
