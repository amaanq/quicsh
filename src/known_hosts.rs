//! Host key lookup in OpenSSH `known_hosts` text.

use std::{
   env,
   fs::{
      self,
      DirBuilder,
      OpenOptions,
   },
   io::{
      self,
      Write as _,
   },
   iter,
   os::unix::fs::{
      DirBuilderExt as _,
      OpenOptionsExt as _,
   },
   path::{
      Path,
      PathBuf,
   },
   time::{
      SystemTime,
      UNIX_EPOCH,
   },
};

use ring::hmac::{
   HMAC_SHA1_FOR_LEGACY_USE_ONLY,
   Key,
   verify,
};

use crate::{
   certificate::{
      Certificate,
      Kind,
   },
   error::Error,
   key::{
      PublicKey,
      decode,
   },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
   /// The host is listed with this key.
   Known,
   /// The host has no ed25519 entry.
   Unknown,
   /// The host is listed with a different ed25519 key.
   Changed,
   /// The key is listed as revoked for this host.
   Revoked,
}

/// The known hosts text the client reads.
pub struct KnownHosts {
   /// The file `qsh` writes, whose `[host]:port` entries decide alone.
   pub own:    String,
   /// The OpenSSH files, which can confirm a key but not contradict one.
   pub shared: String,
}

impl KnownHosts {
   /// Reads `~/.ssh/known_hosts_quicsh` and every file in `shared_paths`.
   ///
   /// # Errors
   ///
   /// Fails when `HOME` is unset or an existing file cannot be read.
   pub fn load(shared_paths: &[PathBuf]) -> Result<(Self, PathBuf), Error> {
      let home = env::var_os("HOME")
         .map(PathBuf::from)
         .ok_or_else(|| Error::HostKey("HOME is not set".to_owned()))?;
      let own = home.join(".ssh/known_hosts_quicsh");
      let mut known = Self {
         own:    read_file(&own)?,
         shared: String::new(),
      };

      for path in shared_paths.iter().filter(|&path| *path != own) {
         known.shared.push_str(&read_file(path)?);
      }

      Ok((known, own))
   }

   /// Appends a `[host]:port` entry for `key` to `own`, creating parent dirs.
   ///
   /// # Errors
   ///
   /// Fails when the directory or file cannot be created or written.
   pub fn record(own: &Path, host: &str, port: u16, key: &PublicKey) -> Result<(), Error> {
      if let Some(parent) = own.parent() {
         DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| Error::HostKey(format!("creating {}: {error}", parent.display())))?;
      }

      let mut file = OpenOptions::new()
         .append(true)
         .create(true)
         .mode(0o600)
         .open(own)
         .map_err(|error| Error::HostKey(format!("opening {}: {error}", own.display())))?;

      file
         .write_all(entry(host, port, key).as_bytes())
         .map_err(|error| Error::HostKey(format!("writing {}: {error}", own.display())))
   }

   /// Verifies `key` for `host:port` without prompting, recording unknown keys
   /// when `accept_new` is true.
   ///
   /// # Errors
   ///
   /// Fails when `key` changed, is revoked, or is unknown with `accept_new`
   /// off.
   pub fn verify_headless(
      shared_paths: &[PathBuf],
      host: &str,
      port: u16,
      key: &PublicKey,
      accept_new: bool,
   ) -> Result<(), Error> {
      let (known, own) = Self::load(shared_paths)?;
      let fingerprint = key.fingerprint();
      match known.check(host, port, key) {
         Trust::Known => Ok(()),
         Trust::Changed => {
            Err(Error::HostKey(format!(
               "host key for [{host}]:{port} changed to {fingerprint}"
            )))
         },
         Trust::Revoked => Err(Error::HostKey(format!("host key {fingerprint} is revoked"))),
         Trust::Unknown if accept_new => Self::record(&own, host, port, key),
         Trust::Unknown => {
            Err(Error::HostKey(format!(
               "unknown host key for [{host}]:{port} ({fingerprint})"
            )))
         },
      }
   }

   /// Whether a raw host certificate `blob` vouches for `host_key` on `host`
   /// under one of `trusted` certificate authorities right now.
   #[must_use]
   pub fn verify_cert(
      host: &str,
      host_key: &PublicKey,
      trusted: &[PublicKey],
      blob: &[u8],
   ) -> bool {
      let now = SystemTime::now()
         .duration_since(UNIX_EPOCH)
         .map_or(u64::MAX, |since| since.as_secs());

      Certificate::from_blob(blob).is_ok_and(|cert| {
         *cert.key() == *host_key
            && trusted.contains(cert.authority())
            && cert.admits(Kind::Host, iter::once(host), now)
      })
   }

   /// Decides whether `key` is trusted for `host` on `port`.
   ///
   /// OpenSSH entries describe sshd on TCP, and a server may give `qshd` on the
   /// same port number another key, so only the client's own file can report
   /// [`Trust::Changed`].
   #[must_use]
   pub fn check(&self, host: &str, port: u16, key: &PublicKey) -> Trust {
      let lowered = host.to_ascii_lowercase();
      let ported = name(&lowered, port);
      let verdicts = [
         lookup(&self.own, &ported, key),
         lookup(&self.shared, &ported, key),
         lookup(&self.shared, &lowered, key),
      ];

      if verdicts.contains(&Trust::Revoked) {
         return Trust::Revoked;
      }

      match verdicts[0] {
         Trust::Unknown if verdicts.contains(&Trust::Known) => Trust::Known,
         Trust::Unknown => Trust::Unknown,
         decided => decided,
      }
   }

   /// The keys of the certificate authorities that `@cert-authority` lines
   /// name for `host`, by its bare name or by its name with `port`.
   #[must_use]
   pub fn authorities(&self, host: &str, port: u16) -> Vec<PublicKey> {
      let lowered = host.to_ascii_lowercase();
      let ported = name(&lowered, port);

      [&self.own, &self.shared]
         .into_iter()
         .flat_map(|text| text.lines())
         .filter_map(|line| line.trim().strip_prefix("@cert-authority"))
         .filter_map(|rest| rest.trim_start().split_once(char::is_whitespace))
         .filter(|&(hosts, _)| matches(hosts, &lowered) || matches(hosts, &ported))
         .filter_map(|(_, listed)| listed.parse().ok())
         .collect()
   }
}

/// Reads one known hosts file, returning empty text when it does not exist.
fn read_file(path: &Path) -> Result<String, Error> {
   match fs::read_to_string(path) {
      Ok(mut text) => {
         text.push('\n');
         Ok(text)
      },
      Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
      Err(error) => {
         Err(Error::HostKey(format!(
            "reading {}: {error}",
            path.display()
         )))
      },
   }
}

/// The line that records `key` for `host` on `port`.
#[must_use]
pub fn entry(host: &str, port: u16, key: &PublicKey) -> String {
   format!("{} {key}\n", name(&host.to_ascii_lowercase(), port))
}

/// The `[host]:port` form that names one port of a host.
fn name(host: &str, port: u16) -> String {
   format!("[{host}]:{port}")
}

/// What the entries for `name` say about `key`.
fn lookup(text: &str, name: &str, key: &PublicKey) -> Trust {
   let mut trust = Trust::Unknown;

   for line in text.lines().map(str::trim) {
      if line.is_empty() || line.starts_with('#') {
         continue;
      }

      let (marker, rest) = if line.starts_with('@') {
         line.split_once(char::is_whitespace).unwrap_or((line, ""))
      } else {
         ("", line)
      };

      let Some((hosts, listed)) = rest.trim_start().split_once(char::is_whitespace) else {
         continue;
      };

      if marker == "@cert-authority" || !matches(hosts, name) {
         continue;
      }

      let Ok(parsed) = listed.parse::<PublicKey>() else {
         continue;
      };

      match (marker, parsed == *key) {
         ("@revoked", true) => return Trust::Revoked,
         ("@revoked", false) => {},
         (_, true) => trust = Trust::Known,
         (_, false) if trust == Trust::Unknown => trust = Trust::Changed,
         (_, false) => {},
      }
   }

   trust
}

/// Whether a host field, hashed or a pattern list, covers `name`.
fn matches(hosts: &str, name: &str) -> bool {
   if let Some(hashed) = hosts.strip_prefix("|1|") {
      let Some((salt, hash)) = hashed.split_once('|') else {
         return false;
      };

      let (Ok(seed), Ok(expected)) = (decode(salt), decode(hash)) else {
         return false;
      };

      let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &seed);
      return verify(&key, name.as_bytes(), &expected).is_ok();
   }

   let mut matched = false;

   for pattern in hosts.split(',') {
      match pattern.strip_prefix('!') {
         Some(negated) if glob(negated.as_bytes(), name.as_bytes()) => return false,
         Some(_) => {},
         None => matched |= glob(pattern.as_bytes(), name.as_bytes()),
      }
   }

   matched
}

/// Whether `name` matches a pattern with `*` and `?`.
#[must_use]
pub fn glob(pattern: &[u8], name: &[u8]) -> bool {
   match pattern.split_first() {
      None => name.is_empty(),
      Some((&b'*', rest)) => (0..=name.len()).any(|skip| glob(rest, &name[skip..])),
      Some((&b'?', rest)) => !name.is_empty() && glob(rest, &name[1..]),
      Some((literal, rest)) => name.first() == Some(literal) && glob(rest, &name[1..]),
   }
}

#[cfg(test)]
mod tests {
   use ring::hmac::{
      HMAC_SHA1_FOR_LEGACY_USE_ONLY,
      Key,
      sign,
   };

   use crate::{
      key::{
         PublicKey,
         encode,
      },
      known_hosts::{
         KnownHosts,
         Trust,
         entry,
      },
   };

   /// The key the server presents.
   const OURS: PublicKey = PublicKey::Ed25519([1; 32]);
   /// Some other key.
   const THEIRS: PublicKey = PublicKey::Ed25519([2; 32]);

   /// `text` as the file `qsh` writes.
   fn own(text: &str) -> KnownHosts {
      KnownHosts {
         own:    text.to_owned(),
         shared: String::new(),
      }
   }

   /// `text` as an OpenSSH file.
   fn shared(text: &str) -> KnownHosts {
      KnownHosts {
         own:    String::new(),
         shared: text.to_owned(),
      }
   }

   /// A `[host]:port` entry outranks the plain entry for the same host.
   #[test]
   fn port_entry_decides_alone() {
      let text = format!("{}host {OURS}\n", entry("Host", 4222, &THEIRS));

      assert_eq!(
         own(&text).check("host", 4222, &THEIRS),
         Trust::Known,
         "listed for the port"
      );
      assert_eq!(
         own(&text).check("HOST", 4222, &OURS),
         Trust::Changed,
         "port entry differs"
      );
   }

   /// The sshd entry can confirm a key but cannot contradict one.
   #[test]
   fn plain_entry_only_confirms() {
      let text = format!("# comment\nhost,10.0.0.1 {OURS} comment\n");

      assert_eq!(
         shared(&text).check("host", 22, &OURS),
         Trust::Known,
         "sshd key reused"
      );
      assert_eq!(
         shared(&text).check("10.0.0.1", 22, &THEIRS),
         Trust::Unknown,
         "other port, other key"
      );
   }

   /// An OpenSSH entry for the port describes TCP, so it cannot contradict
   /// the key either.
   #[test]
   fn openssh_port_entry_only_confirms() {
      let text = entry("host", 2001, &THEIRS);

      assert_eq!(
         shared(&text).check("host", 2001, &THEIRS),
         Trust::Known,
         "same key as sshd"
      );
      assert_eq!(
         shared(&text).check("host", 2001, &OURS),
         Trust::Unknown,
         "sshd has another key"
      );
   }

   /// A revoked key is refused even when another line lists it.
   #[test]
   fn revoked_wins() {
      let text = format!("host {OURS}\n@revoked * {OURS}\n@revoked * {THEIRS}\n");

      assert_eq!(
         shared(&text).check("host", 22, &OURS),
         Trust::Revoked,
         "revoked for every host"
      );
   }

   /// A negated pattern excludes a host that a wildcard would cover.
   #[test]
   fn negation_excludes() {
      let text = format!("*.example.com,!bad.example.com {OURS}\n");

      assert_eq!(
         shared(&text).check("good.example.com", 22, &OURS),
         Trust::Known,
         "wildcard"
      );
      assert_eq!(
         shared(&text).check("bad.example.com", 22, &OURS),
         Trust::Unknown,
         "negated"
      );
   }

   /// A hashed host field matches the name it was made from.
   #[test]
   fn hashed_host_matches() {
      let salt = [9; 20];
      let hash = sign(
         &Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt),
         b"[host]:4222",
      );
      let text = format!("|1|{}|{} {OURS}\n", encode(&salt), encode(hash.as_ref()));

      assert_eq!(
         shared(&text).check("host", 4222, &OURS),
         Trust::Known,
         "hash of the name"
      );
      assert_eq!(
         shared(&text).check("other", 4222, &OURS),
         Trust::Unknown,
         "hash of another name"
      );
   }
}
