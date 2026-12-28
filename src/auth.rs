//! User authentication on the control stream.
//!
//! - The client signs a challenge derived from the TLS exporter, so a signature
//!   is valid for one connection to one server key only.
//! - The challenge uses the `SSHSIG` framing of `ssh-keygen -Y sign` under its
//!   own namespace. A signature made here cannot pass as an SSH login
//!   signature, and the reverse holds too.
//! - Plain and FIDO-backed keys take the same path, since both sign through the
//!   agent.

use std::{
   env,
   ffi::OsString,
   fs::{
      self,
      DirBuilder,
      File,
   },
   io,
   iter,
   net::IpAddr,
   os::unix::{
      ffi::{
         OsStrExt as _,
         OsStringExt as _,
      },
      fs::{
         DirBuilderExt as _,
         MetadataExt as _,
      },
   },
   path::{
      Path,
      PathBuf,
   },
   process::{
      Command,
      Stdio,
   },
};

use quinn_proto::Connection;
use ring::{
   digest::{
      SHA512,
      digest,
   },
   rand::{
      SecureRandom as _,
      SystemRandom,
   },
};

use crate::{
   agent::Agent,
   certificate::{
      Certificate,
      Kind,
   },
   error::Error,
   key::{
      Presence,
      PublicKey,
      decode,
      public_from_openssh,
   },
   wire::{
      Reader,
      put_string,
   },
};

/// TLS exporter label that binds a login to one connection.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-quicsh-auth";
/// `SSHSIG` namespace that keeps these signatures out of other protocols.
pub const NAMESPACE: &str = "quicsh-auth";

/// A key pair on disk used to match agent keys or sign via `ssh-keygen`.
#[derive(Clone)]
pub struct Identity {
   /// The public half.
   pub public: PublicKey,
   /// The private key file, for when no agent holds the key.
   pub file:   PathBuf,
}

impl Identity {
   /// Reads the public half beside a key file, or extracts it from the private
   /// key file when no `.pub` file exists. `path` may name either half.
   ///
   /// # Errors
   ///
   /// Fails when the key file cannot be read or parsed.
   pub fn load(path: &Path) -> Result<Self, Error> {
      let (half, file) = if path.extension().is_some_and(|ext| ext == "pub") {
         (path.to_owned(), path.with_extension(""))
      } else {
         let mut name = path.to_owned().into_os_string();
         name.push(".pub");
         (PathBuf::from(name), path.to_owned())
      };

      let public = match fs::read_to_string(&half) {
         Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let text = fs::read_to_string(&file)
               .map_err(|err| Error::Auth(format!("reading key {}: {err}", file.display())))?;
            public_from_openssh(&text)?
         },
         Ok(text) => text.parse()?,
         Err(err) => {
            return Err(Error::Auth(format!(
               "reading public key {}: {err}",
               half.display()
            )));
         },
      };

      Ok(Self { public, file })
   }
}

/// Reads the companion `<path>-cert.pub` certificate if one exists and parses.
#[must_use]
pub fn beside(path: &Path) -> Option<Certificate> {
   let mut name = path.to_owned().into_os_string();
   name.push("-cert.pub");
   fs::read_to_string(name).ok()?.parse().ok()
}

/// Existing default key files in `~/.ssh`, in OpenSSH preference order.
#[must_use]
pub fn default_identity_files() -> Vec<PathBuf> {
   let ssh = env::var_os("HOME").map_or_default(|home| PathBuf::from(home).join(".ssh"));
   [
      "id_ed25519",
      "id_ed25519_sk",
      "id_ecdsa",
      "id_ecdsa_sk",
      "id_rsa",
   ]
   .into_iter()
   .map(|name| ssh.join(name))
   .filter(|file| file.exists())
   .collect()
}

/// Signs `payload` with `ssh-keygen -Y sign`. When `batch` is true, passphrase
/// and PIN prompts are suppressed so locked keys fail immediately.
///
/// # Errors
///
/// Fails when temp directory setup, `ssh-keygen`, or signature parsing fails.
pub fn sign_with_file(
   file: &Path,
   payload: &[u8],
   batch: bool,
) -> Result<(PublicKey, Vec<u8>), Error> {
   let mut random = [0_u8; 8];
   SystemRandom::new()
      .fill(&mut random)
      .map_err(|_| Error::Auth("system random source failed".to_owned()))?;

   let directory = env::temp_dir().join(format!("quicsh-{:016x}", u64::from_be_bytes(random)));
   let input = directory.join("login");

   DirBuilder::new()
      .mode(0o700)
      .create(&directory)
      .map_err(|err| Error::Auth(format!("creating {}: {err}", directory.display())))?;

   let signed = fs::write(&input, payload)
      .map_err(|err| Error::Auth(format!("writing sign payload: {err}")))
      .and_then(|()| {
         let mut command = Command::new("ssh-keygen");
         command
            .args(["-Y", "sign", "-q", "-n", NAMESPACE, "-f"])
            .arg(file)
            .arg(&input);

         if batch {
            command
               .env("SSH_ASKPASS_REQUIRE", "force")
               .env("SSH_ASKPASS", "false")
               .stdin(Stdio::null())
               .stdout(Stdio::null())
               .stderr(Stdio::null());
         } else {
            command.stdin(File::open("/dev/tty").map_or_else(|_| Stdio::null(), Stdio::from));
         }

         let status = command
            .status()
            .map_err(|err| Error::Auth(format!("starting ssh-keygen: {err}")))?;

         if !status.success() {
            return Err(Error::Auth(format!(
               "ssh-keygen could not sign with {}",
               file.display()
            )));
         }

         fs::read_to_string(directory.join("login.sig"))
            .map_err(|err| Error::Auth(format!("reading signature: {err}")))
      });

   let _ = fs::remove_dir_all(&directory);
   armored(&signed?)
}

/// Inputs for public-key authentication via `ssh-agent` and identity files.
pub struct KeySource<'source> {
   /// Remote account name.
   pub user:         &'source str,
   /// Path to the `ssh-agent` socket, when enabled.
   pub agent:        Option<&'source Path>,
   /// Explicitly requested keys, or empty to try all agent/default keys.
   pub keys:         &'source [Identity],
   /// Pre-loaded user certificates matched by public key.
   pub certificates: &'source [Certificate],
   /// Suppresses interactive prompts and skips unreadable/locked keys.
   pub batch:        bool,
}

/// Result of iterating through available agent and file keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOutcome {
   /// The caller stopped iteration (the server accepted a key or closed).
   Accepted,
   /// Every offered key was rejected; `keyless` is true when none existed.
   Exhausted {
      /// True when neither the agent nor `~/.ssh` produced any usable key.
      keyless: bool,
   },
}

/// Signs and offers every matching agent key, then falls back to identity
/// files. `offer` returns `true` when the server rejected the key and iteration
/// should continue, or `false` to stop.
///
/// # Errors
///
/// Fails in interactive mode when the agent or `ssh-keygen` fails to sign.
pub fn offer_keys<F>(
   source: &KeySource<'_>,
   secret: &[u8; 32],
   mut offer: F,
) -> Result<KeyOutcome, Error>
where
   F: FnMut(Request) -> bool,
{
   let mut tried = Vec::new();
   let certified = |key: &PublicKey| {
      source
         .certificates
         .iter()
         .find(|certificate| certificate.key() == key)
         .cloned()
   };

   if let Some(socket) = source.agent {
      let connected = Agent::connect(socket).and_then(|mut agent| {
         let mut identities = agent.identities()?;
         identities.sort_by_key(|identity| identity.certificate.is_none());
         Ok((agent, identities))
      });

      match connected {
         Ok((mut agent, identities)) => {
            let data = challenge(secret, source.user);
            for identity in identities {
               let wanted = source.keys.is_empty()
                  || source.keys.iter().any(|named| named.public == identity.key);
               if !wanted || tried.contains(&identity.key) {
                  continue;
               }
               tried.push(identity.key.clone());

               let signature = match agent.sign(&identity, &data) {
                  Ok(sig) => sig,
                  Err(_) if source.batch => continue,
                  Err(err) => return Err(err),
               };
               let request = Request {
                  user: source.user.to_owned(),
                  signature,
                  certificate: identity
                     .certificate
                     .or_else(|| certified(&identity.key))
                     .map(Box::new),
                  key: identity.key,
               };
               if !offer(request) {
                  return Ok(KeyOutcome::Accepted);
               }
            }
         },
         Err(_) if source.batch => {},
         Err(err) => return Err(err),
      }
   }

   let files = if source.keys.is_empty() && tried.is_empty() {
      default_identity_files()
   } else {
      source
         .keys
         .iter()
         .filter(|named| !tried.contains(&named.public))
         .map(|named| named.file.clone())
         .collect()
   };

   let keyless = files.is_empty() && tried.is_empty();
   let payload = message(secret, source.user);

   for file in files {
      let (key, signature) = match sign_with_file(&file, &payload, source.batch) {
         Ok(pair) => pair,
         Err(_) if source.batch => continue,
         Err(err) => return Err(err),
      };
      let request = Request {
         user: source.user.to_owned(),
         certificate: certified(&key).or_else(|| beside(&file)).map(Box::new),
         key,
         signature,
      };
      if !offer(request) {
         return Ok(KeyOutcome::Accepted);
      }
   }

   Ok(KeyOutcome::Exhausted { keyless })
}

/// The secret both sides derive from this connection's TLS handshake.
///
/// # Errors
///
/// Fails when the handshake has not produced keys yet.
pub fn exporter(connection: &Connection) -> Result<[u8; 32], Error> {
   let mut secret = [0; 32];

   connection
      .crypto_session()
      .export_keying_material(&mut secret, EXPORTER_LABEL, &[])
      .map_err(|_| Error::Exporter)?;

   Ok(secret)
}

/// What `ssh-keygen -Y sign` takes on standard input to produce the signature
/// over [`challenge`], since it hashes and frames its input the same way.
#[must_use]
pub fn message(exporter: &[u8; 32], user: &str) -> Vec<u8> {
   let mut message = Vec::new();
   put_string(&mut message, exporter);
   put_string(&mut message, user.as_bytes());
   message
}

/// Reads the armored output of `ssh-keygen -Y sign` and returns the signing
/// key with the signature blob.
///
/// # Errors
///
/// Fails when the text is malformed or was made for another namespace or
/// hash.
pub fn armored(text: &str) -> Result<(PublicKey, Vec<u8>), Error> {
   let body = text
      .lines()
      .map(str::trim)
      .filter(|line| !line.starts_with("-----"))
      .collect::<String>();

   let bytes = decode(&body)?;
   let mut reader = Reader::new(bytes.strip_prefix(b"SSHSIG").ok_or(Error::Signature)?);

   let version = reader.u32()?;
   let key = PublicKey::from_blob(reader.string()?)?;
   let namespace = reader.string()?;
   let _reserved = reader.string()?;
   let hash = reader.string()?;
   let signature = reader.string()?.to_vec();

   if version != 1 || namespace != NAMESPACE.as_bytes() || hash != b"sha512" || !reader.is_empty() {
      return Err(Error::Signature);
   }

   Ok((key, signature))
}

/// The bytes a key signs to log `user` in on the connection behind `exporter`.
#[must_use]
pub fn challenge(exporter: &[u8; 32], user: &str) -> Vec<u8> {
   let message = message(exporter, user);

   let mut signed = b"SSHSIG".to_vec();
   put_string(&mut signed, NAMESPACE.as_bytes());
   put_string(&mut signed, b"");
   put_string(&mut signed, b"sha512");
   put_string(&mut signed, digest(&SHA512, &message).as_ref());
   signed
}

pub struct Request {
   pub user:        String,
   pub key:         PublicKey,
   pub signature:   Vec<u8>,
   /// What a certificate authority says about the key.
   pub certificate: Option<Box<Certificate>>,
}

impl Request {
   /// # Errors
   ///
   /// Fails when the signature does not cover this connection and user, or
   /// the certificate is about another key.
   pub fn verify(&self, exporter: &[u8; 32]) -> Result<Presence, Error> {
      if self
         .certificate
         .as_ref()
         .is_some_and(|certificate| *certificate.key() != self.key)
      {
         return Err(Error::Signature);
      }

      self
         .key
         .verify(&challenge(exporter, &self.user), &self.signature)
   }
}

/// A user of this machine.
pub struct Account {
   pub name:  String,
   pub uid:   u32,
   pub gid:   u32,
   pub home:  PathBuf,
   pub shell: PathBuf,
}

impl Account {
   /// Finds `name` in `/etc/passwd`, then in the other sources `getent`
   /// knows.
   ///
   /// # Errors
   ///
   /// Fails when `/etc/passwd` cannot be read.
   pub fn lookup(name: &str) -> Result<Option<Self>, Error> {
      let passwd = fs::read_to_string("/etc/passwd").map_err(Error::Passwd)?;

      Ok(Self::listed(&passwd, name).or_else(|| Self::listed(&getent("passwd", name)?, name)))
   }

   /// The entry for `name` among `passwd` lines. `getent` also answers a
   /// user ID with the entry it belongs to, so the name must match.
   fn listed(passwd: &str, name: &str) -> Option<Self> {
      passwd.lines().find_map(|line| {
         let fields = line.split(':').collect::<Vec<&str>>();
         let [user, _password, uid, gid, _gecos, home, shell] = *fields.as_slice() else {
            return None;
         };

         (user == name).then_some(())?;

         Some(Self {
            name:  name.to_owned(),
            uid:   uid.parse().ok()?,
            gid:   gid.parse().ok()?,
            home:  PathBuf::from(home),
            shell: PathBuf::from(shell),
         })
      })
   }

   /// The primary group followed by every group that lists this account as
   /// a member, in `/etc/group` or in the other sources `getent` knows.
   ///
   /// # Errors
   ///
   /// Fails when `/etc/group` cannot be read.
   pub fn groups(&self) -> Result<Vec<u32>, Error> {
      let group = fs::read_to_string("/etc/group").map_err(Error::Passwd)?;

      let supplementary = group.lines().filter_map(|line| {
         let fields = line.split(':').collect::<Vec<&str>>();
         let [_name, _password, gid, members] = *fields.as_slice() else {
            return None;
         };

         members
            .split(',')
            .any(|member| member == self.name)
            .then(|| gid.parse().ok())?
      });

      let mut groups = iter::once(self.gid)
         .chain(supplementary)
         .collect::<Vec<u32>>();

      let known = getent("initgroups", &self.name).unwrap_or_default();

      for gid in known
         .split_ascii_whitespace()
         .skip(1)
         .filter_map(|field| field.parse().ok())
      {
         if !groups.contains(&gid) {
            groups.push(gid);
         }
      }

      Ok(groups)
   }

   /// Whether `key` may log in to this account.
   ///
   /// `keys_files` are read in order, `~/.ssh/authorized_keys` without any.
   /// `%u` in one stands for the account's name, `%h` for its home and `%%`
   /// for `%`, as in sshd's `AuthorizedKeysFile`. A file inside the home is
   /// ignored unless only the account or root can write it and every
   /// directory up to the home, and one elsewhere is a file the server
   /// operator vouches for.
   ///
   /// The answer is what the first line that lists `key` and applies to
   /// `attempt` permits. A `cert-authority` line lists every key that the
   /// attempt has a certificate for from that authority, when the
   /// certificate names the account or one of the line's `principals`. A line
   /// with an option this server cannot enforce is skipped, because honoring
   /// the key without the restriction would grant more than the line allows.
   ///
   /// # Errors
   ///
   /// Fails when the file exists but cannot be read.
   pub fn authorizes(
      &self,
      key: &PublicKey,
      keys_files: &[PathBuf],
      attempt: &Attempt<'_>,
   ) -> Result<Option<Permit>, Error> {
      let default = [self.home.join(".ssh/authorized_keys")];
      let patterns = if keys_files.is_empty() {
         &default[..]
      } else {
         keys_files
      };

      for pattern in patterns {
         let path = self.expand(pattern);

         let guarded = path.starts_with(&self.home)
            && !path
               .ancestors()
               .take_while(|dir| dir.starts_with(&self.home))
               .all(|dir| self.controls(dir));

         if guarded {
            continue;
         }

         let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::AuthorizedKeys(error)),
         };

         let permit = text
            .lines()
            .filter_map(entry)
            .find_map(|(options, listed)| {
               Permit::parse(options, &listed, (&self.name, key), attempt)
            });

         if permit.is_some() {
            return Ok(permit);
         }
      }

      Ok(None)
   }

   /// `pattern` with its `%u`, `%h` and `%%` filled in.
   fn expand(&self, pattern: &Path) -> PathBuf {
      let mut expanded = Vec::new();
      let mut bytes = pattern.as_os_str().as_bytes().iter().copied();

      while let Some(byte) = bytes.next() {
         if byte != b'%' {
            expanded.push(byte);
            continue;
         }

         match bytes.next() {
            Some(b'u') => expanded.extend_from_slice(self.name.as_bytes()),
            Some(b'h') => expanded.extend_from_slice(self.home.as_os_str().as_bytes()),
            _ => expanded.push(b'%'),
         }
      }

      PathBuf::from(OsString::from_vec(expanded))
   }

   /// Whether one of the `authorities`, a file with a key on each line,
   /// signed a certificate for `key` that names this account. That is what
   /// `TrustedUserCAKeys` does in `sshd`.
   ///
   /// # Errors
   ///
   /// Fails when the file cannot be read.
   pub fn certified(
      &self,
      key: &PublicKey,
      authorities: &Path,
      attempt: &Attempt<'_>,
   ) -> Result<Option<Permit>, Error> {
      let text = fs::read_to_string(authorities).map_err(Error::AuthorizedKeys)?;

      Ok(text.lines().filter_map(entry).find_map(|(_, listed)| {
         Permit::parse("cert-authority", &listed, (&self.name, key), attempt)
      }))
   }

   /// Whether only the account or root can write `path`.
   fn controls(&self, path: &Path) -> bool {
      fs::metadata(path).is_ok_and(|metadata| {
         (metadata.uid() == self.uid || metadata.uid() == 0) && metadata.mode() & 0o022 == 0
      })
   }
}

/// What `getent` prints for `key` in `database`, which covers LDAP,
/// `systemd-homed` and whatever else the name service switch lists. `None`
/// means it found nothing or is not installed.
#[cfg(target_os = "linux")]
fn getent(database: &str, key: &str) -> Option<String> {
   answer("getent", &[database, "--", plain(key)?])
}

/// Queries Directory Services via `dscacheutil` / `id` and formats the
/// result like `getent`.
#[cfg(not(target_os = "linux"))]
fn getent(database: &str, key: &str) -> Option<String> {
   let name = plain(key)?;

   if database == "initgroups" {
      let groups = answer("id", &["-G", name])?;
      return Some(format!("{name} {groups}"));
   }

   let entry = answer("dscacheutil", &["-q", "user", "-a", "name", name])?;
   let field = |wanted: &str| {
      entry.lines().find_map(|line| {
         let (label, value) = line.split_once(": ")?;
         (label == wanted).then_some(value)
      })
   };

   // Preserve the queried name (Directory Services also resolves aliases
   // like `sshd` -> `_sshd`).
   Some(format!(
      "{name}:*:{}:{}::{}:{}",
      field("uid")?,
      field("gid")?,
      field("dir")?,
      field("shell")?
   ))
}

/// Validates `key` as a safe account name (non-empty, not starting with `-`).
fn plain(key: &str) -> Option<&str> {
   let named = !key.is_empty()
      && !key.starts_with('-')
      && key
         .chars()
         .all(|letter| letter.is_ascii_alphanumeric() || "._@-".contains(letter));

   named.then_some(key)
}

/// Runs `program` with `arguments` and returns stdout on success.
fn answer(program: &str, arguments: &[&str]) -> Option<String> {
   let output = Command::new(program)
      .args(arguments)
      .stdin(Stdio::null())
      .stderr(Stdio::null())
      .output()
      .ok()?;

   output
      .status
      .success()
      .then(|| String::from_utf8(output.stdout).ok())?
}

/// The circumstances of one login, which the options on a key's line are
/// checked against.
pub struct Attempt<'login> {
   /// Where the client is.
   pub remote:      IpAddr,
   /// What the signature says about the person at the key.
   pub presence:    Presence,
   /// The time, in seconds since 1970.
   pub now:         u64,
   /// What a certificate authority says about the key.
   pub certificate: Option<&'login Certificate>,
}

/// What a login must show about the person at a FIDO key.
struct Required {
   /// A touch.
   touch:  bool,
   /// A PIN or a fingerprint.
   verify: bool,
}

/// Which ports a key may forward.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Forwarding {
   /// Whether the key may forward at all.
   pub allowed: bool,
   /// The `host:port` patterns the server may connect to, or none for any.
   pub targets: Vec<String>,
   /// The ports the server may listen on, as written, or none for any.
   pub ports:   Vec<String>,
}

impl Forwarding {
   /// Whether the server may connect to `host:port` for the client. The
   /// host is compared as the client wrote it, with no name lookup.
   #[must_use]
   pub fn permits_open(&self, host: &str, port: u16) -> bool {
      let target = format!("{host}:{port}");

      self.allowed
         && (self.targets.is_empty()
            || self
               .targets
               .iter()
               .any(|pattern| glob(pattern.as_bytes(), target.as_bytes())))
   }

   /// Whether the server may connect to a Unix socket for the client. As
   /// in OpenSSH, a key with `permitopen` may reach only what that lists,
   /// and it cannot list a socket.
   #[must_use]
   pub const fn permits_reach(&self) -> bool {
      self.allowed && self.targets.is_empty()
   }

   /// Whether the server may listen on a Unix socket for the client.
   #[must_use]
   pub const fn permits_bind(&self) -> bool {
      self.allowed && self.ports.is_empty()
   }

   /// Whether the server may listen on `port` for the client.
   #[must_use]
   pub fn permits_listen(&self, port: u16) -> bool {
      self.allowed
         && (self.ports.is_empty()
            || self.ports.iter().any(|listed| {
               let wanted = listed.rsplit(':').next().unwrap_or_default();
               wanted == "*" || wanted.parse() == Ok(port)
            }))
   }
}

/// What a key may do, from the options on its `authorized_keys` line.
#[derive(Debug, PartialEq, Eq)]
pub struct Permit {
   /// Runs in place of whatever the client asks for.
   pub command:    Option<String>,
   /// Whether a session may have a terminal.
   pub terminal:   bool,
   /// Whether a session may reach the client's SSH agent.
   pub agent:      bool,
   /// Which ports the client may forward.
   pub forwarding: Forwarding,
}

impl Permit {
   /// What a login without limits may do.
   #[must_use]
   pub fn whole() -> Self {
      Self {
         command:    None,
         terminal:   true,
         agent:      true,
         forwarding: Forwarding {
            allowed: true,
            ..Forwarding::default()
         },
      }
   }

   /// Takes on the limits of the certificate that let the key in. `None`
   /// means it has one this server cannot enforce, or one that keeps this
   /// login out.
   fn narrow(
      &mut self,
      certificate: &Certificate,
      remote: IpAddr,
      required: &mut Required,
   ) -> Option<()> {
      for (name, value) in certificate.critical() {
         let text = str::from_utf8(value).ok()?;

         match name {
            // As in sshd, a line and a certificate that force different
            // commands let nobody in.
            "force-command" => {
               if self.command.as_deref().is_some_and(|forced| forced != text) {
                  return None;
               }

               self.command = Some(text.to_owned());
            },
            "source-address" if admits(text, remote) => {},
            "verify-required" => required.verify = true,
            _ => return None,
         }
      }

      self.terminal &= certificate.extends("permit-pty");
      self.agent &= certificate.extends("permit-agent-forwarding");
      self.forwarding.allowed &= certificate.extends("permit-port-forwarding");
      required.touch &= !certificate.extends("no-touch-required");

      Some(())
   }

   /// Reads the options of the line that lists `listed` for a login as
   /// `user` with `key`. `None` means the line does not apply, which covers
   /// an option this server cannot enforce.
   fn parse(
      options: &str,
      listed: &PublicKey,
      (user, key): (&str, &PublicKey),
      attempt: &Attempt<'_>,
   ) -> Option<Self> {
      let mut required = Required {
         touch:  true,
         verify: false,
      };
      let mut authority = false;
      let mut principals = None;

      let mut permit = Self::whole();

      for option in split(options, ',').filter(|option| !option.is_empty()) {
         let (name, value) = match option.split_once('=') {
            Some((name, quoted)) => (name, Some(unquote(quoted)?)),
            None => (option, None),
         };

         match (name.to_ascii_lowercase().as_str(), value) {
            ("restrict", None) => {
               permit.terminal = false;
               permit.agent = false;
               permit.forwarding.allowed = false;
            },
            ("pty", None) => permit.terminal = true,
            ("no-pty", None) => permit.terminal = false,
            ("agent-forwarding", None) => permit.agent = true,
            ("no-agent-forwarding", None) => permit.agent = false,
            ("port-forwarding", None) => permit.forwarding.allowed = true,
            ("no-port-forwarding", None) => permit.forwarding.allowed = false,
            ("no-touch-required", None) => required.touch = false,
            ("verify-required", None) => required.verify = true,
            ("cert-authority", None) => authority = true,
            ("principals", Some(list)) => principals = Some(list),
            // Nothing here forwards X11 or runs `~/.ssh/rc`, and sshd drops
            // `environment` too unless `PermitUserEnvironment` is set.
            ("x11-forwarding" | "no-x11-forwarding" | "user-rc" | "no-user-rc", None)
            | ("environment", Some(_)) => {},
            ("command", Some(line)) => permit.command = Some(line),
            ("permitopen", Some(target)) => {
               permit
                  .forwarding
                  .targets
                  .push(target.replace(['[', ']'], ""));
            },
            ("permitlisten", Some(port)) => permit.forwarding.ports.push(port),
            ("from", Some(list)) if admits(&list, attempt.remote) => {},
            ("expiry-time", Some(when)) if expiry(&when).is_some_and(|end| attempt.now < end) => {},
            _ => return None,
         }
      }

      if authority {
         let certificate = attempt
            .certificate
            .filter(|certificate| certificate.authority() == listed)?;

         let named = principals.as_ref().map_or_else(
            || certificate.admits(Kind::User, iter::once(user), attempt.now),
            |list| certificate.admits(Kind::User, list.split(','), attempt.now),
         );

         if !named {
            return None;
         }

         permit.narrow(certificate, attempt.remote, &mut required)?;
      } else if listed != key {
         return None;
      }

      let present = (!required.touch || attempt.presence.touched)
         && (!required.verify || attempt.presence.verified);
      present.then_some(permit)
   }
}

/// When an `expiry-time` of `YYYYMMDD[HHMM[SS]][Z]` is over, in seconds since
/// 1970. A time without `Z` is local, and the time zone is unknown here, so
/// it counts as the earliest moment it could mean anywhere on Earth.
fn expiry(text: &str) -> Option<u64> {
   let (digits, zoned) = text
      .strip_suffix(['Z', 'z'])
      .map_or((text, false), |rest| (rest, true));

   if !matches!(digits.len(), 8 | 12 | 14) || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
      return None;
   }

   let field = |from: usize, to: usize| {
      digits
         .get(from..to)
         .map_or(Some(0), |part| part.parse::<i64>().ok())
   };

   let (year, month, day) = (field(0, 4)?, field(4, 6)?, field(6, 8)?);

   if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
      return None;
   }

   // The count of days runs over years that start in March, which puts the
   // leap day last.
   let shifted = if month <= 2 { year - 1 } else { year };
   let era = shifted.div_euclid(400);
   let of_era = shifted.rem_euclid(400);
   let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
   let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;

   let seconds = days * 86_400 + field(8, 10)? * 3600 + field(10, 12)? * 60 + field(12, 14)?;
   let earliest = if zoned { seconds } else { seconds - 14 * 3600 };

   u64::try_from(earliest).ok()
}

/// The index of each `separator` in `text` that no double quotes enclose.
fn unquoted(text: &str, separator: impl Fn(char) -> bool) -> impl Iterator<Item = usize> {
   let mut quoted = false;
   let mut escaped = false;

   text.char_indices().filter_map(move |(at, letter)| {
      if letter == '"' && !escaped {
         quoted = !quoted;
      }

      escaped = letter == '\\' && !escaped;
      (!quoted && separator(letter)).then_some(at)
   })
}

/// Splits `text` at each `separator` that no double quotes enclose.
fn split(text: &str, separator: char) -> impl Iterator<Item = &str> {
   let mut start = 0;

   unquoted(text, move |letter| letter == separator)
      .chain(iter::once(text.len()))
      .filter_map(move |end| {
         let part = text.get(start..end);
         start = end + separator.len_utf8();
         part
      })
}

/// The text between double quotes, with `\"` standing for a quote.
fn unquote(value: &str) -> Option<String> {
   let inner = value.strip_prefix('"')?.strip_suffix('"')?;
   Some(inner.replace("\\\"", "\""))
}

/// The options and the key of one `authorized_keys` line.
fn entry(line: &str) -> Option<(&str, PublicKey)> {
   let trimmed = line.trim();

   if let Ok(key) = trimmed.parse() {
      return Some(("", key));
   }

   let (options, rest) =
      trimmed.split_at_checked(unquoted(trimmed, char::is_whitespace).next()?)?;
   Some((options, rest.parse().ok()?))
}

/// Whether a `from=` pattern list lets a client at `remote` in. A pattern is
/// a network in CIDR form or an address with `*` and `?` wildcards, and `!`
/// in front of one keeps its matches out. Host names never match, since
/// nothing here looks a name up.
fn admits(list: &str, remote: IpAddr) -> bool {
   let address = remote.to_string();
   let mut admitted = false;

   for listed in list.split(',') {
      let (negated, pattern) = listed
         .strip_prefix('!')
         .map_or((false, listed), |rest| (true, rest));

      let matched =
         within(pattern, remote).unwrap_or_else(|| glob(pattern.as_bytes(), address.as_bytes()));

      if matched && negated {
         return false;
      }

      admitted |= matched;
   }

   admitted
}

/// Whether `remote` is in the network `pattern` names, or `None` when
/// `pattern` is not in CIDR form.
fn within(pattern: &str, remote: IpAddr) -> Option<bool> {
   let (address, length) = pattern.split_once('/')?;
   let network = address.parse::<IpAddr>().ok()?;
   let bits = length.parse::<u32>().ok()?;

   let shared = |left: u128, right: u128, width: u32| {
      bits <= width && (bits == 0 || (left ^ right) >> (width - bits) == 0)
   };

   Some(match (network, remote) {
      (IpAddr::V4(left), IpAddr::V4(right)) => {
         shared(left.to_bits().into(), right.to_bits().into(), 32)
      },
      (IpAddr::V6(left), IpAddr::V6(right)) => shared(left.to_bits(), right.to_bits(), 128),
      (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
   })
}

/// Whether `text` matches `pattern`, where `*` stands for any run of bytes
/// and `?` for one.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
   match (pattern.split_first(), text.split_first()) {
      (None, None) => true,
      (Some((&b'*', rest)), following) => {
         glob(rest, text) || following.is_some_and(|(_, tail)| glob(pattern, tail))
      },
      (Some((&b'?', rest)), Some((_, tail))) => glob(rest, tail),
      (Some((want, rest)), Some((have, tail))) => want == have && glob(rest, tail),
      (None, Some(_)) | (Some(_), None) => false,
   }
}

#[cfg(test)]
mod tests {
   use std::{
      env,
      fs,
      net::IpAddr,
      path::PathBuf,
      process,
      slice,
   };

   use ring::signature::{
      Ed25519KeyPair,
      KeyPair as _,
   };

   use crate::{
      auth::{
         Account,
         Attempt,
         Forwarding,
         Permit,
         Request,
         challenge,
      },
      key::{
         Presence,
         PublicKey,
      },
      wire::put_string,
   };

   /// A login signature is good for one user on one connection.
   #[test]
   fn signature_binds_user_and_connection() {
      let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();

      let mut signature = Vec::new();
      put_string(&mut signature, b"ssh-ed25519");
      put_string(
         &mut signature,
         pair.sign(&challenge(&[3; 32], "alice")).as_ref(),
      );

      let mut request = Request {
         user: "alice".to_owned(),
         key: PublicKey::Ed25519(pair.public_key().as_ref().try_into().unwrap()),
         signature,
         certificate: None,
      };

      assert!(request.verify(&[3; 32]).is_ok(), "same connection and user");
      assert!(request.verify(&[4; 32]).is_err(), "another connection");

      request.user = "root".to_owned();

      assert!(request.verify(&[3; 32]).is_err(), "another user");
   }

   /// The options on an `authorized_keys` line limit the key, and a line
   /// with an option that cannot be enforced does not log in.
   #[test]
   fn options_limit_a_key() {
      let plain = PublicKey::Ed25519([1; 32]);
      let forced = PublicKey::Ed25519([2; 32]);
      let unknown = PublicKey::Ed25519([3; 32]);

      let path = env::temp_dir().join(format!("quicsh-authorized-keys-{}", process::id()));
      fs::write(
         &path,
         format!(
            "# keys\nfrom=\"10.0.0.0/8,!10.9.*\",restrict,command=\"echo \\\"a, b\\\"\" {forced} \
             backup\ntunnel=\"1\" {unknown}\nexpiry-time=\"20300102\",permitopen=\"db:5432\" \
             {plain} laptop\n"
         ),
      )
      .unwrap();

      let account = Account {
         name:  "alice".to_owned(),
         uid:   1000,
         gid:   1000,
         home:  PathBuf::from("/nonexistent"),
         shell: PathBuf::from("/bin/sh"),
      };

      let inside = IpAddr::from([10, 1, 2, 3]);
      let presence = Presence {
         touched:  true,
         verified: false,
      };

      // The second day of 2030 at noon, in seconds since 1970.
      let noon = 1_893_585_600;
      let at = |key, remote, now| {
         let attempt = Attempt {
            remote,
            presence,
            now,
            certificate: None,
         };

         account
            .authorizes(key, slice::from_ref(&path), &attempt)
            .unwrap()
      };
      let check = |key, remote| at(key, remote, noon - 86_400 * 2);

      let listed = check(&plain, inside);
      let limited = check(&forced, inside);
      let negated = check(&forced, IpAddr::from([10, 9, 2, 3]));
      let outside = check(&forced, IpAddr::from([192, 168, 1, 1]));
      let skipped = check(&unknown, inside);
      let expired = at(&plain, inside, noon);
      fs::remove_file(&path).unwrap();

      let forwarding = listed.map(|permit| permit.forwarding).unwrap();

      assert!(forwarding.permits_open("db", 5432), "permitted target");
      assert!(!forwarding.permits_open("db", 22), "another port");
      assert_eq!(expired, None, "after the expiry time");
      assert_eq!(
         limited,
         Some(Permit {
            command:    Some("echo \"a, b\"".to_owned()),
            terminal:   false,
            agent:      false,
            forwarding: Forwarding::default(),
         }),
         "restricted line"
      );
      assert_eq!(negated, None, "negated pattern");
      assert_eq!(outside, None, "address outside the network");
      assert_eq!(skipped, None, "option that is not enforced");
   }
}
