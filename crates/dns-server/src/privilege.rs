//! Drop root privileges after privileged resources have been created.
//!
//! The daemon may need root to bind port 53 and to read root-owned TLS keys,
//! trust anchors, and zone files. Once listeners and the control socket exist,
//! `username` selects an unprivileged account and the process permanently
//! switches to it. The order matters: supplementary groups and the primary
//! group must be dropped before the user ID, because `setuid` removes the
//! ability to change either afterwards.
//!
//! This module is Unix-only. On other platforms the daemon logs a warning and
//! keeps running as the user that started it.

use std::ffi::CString;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::unistd::{Gid, Uid, User};

/// A failure while resolving, chowning for, or switching to the target user.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PrivilegeError {
    /// The configured name is not present in the system user database.
    #[error("user {0:?} does not exist")]
    UnknownUser(String),
    /// The user database could not be queried.
    #[error("cannot resolve user {user:?}: {source}")]
    Lookup {
        /// Configured user name.
        user: String,
        /// Underlying lookup error.
        #[source]
        source: Errno,
    },
    /// The user name contained a NUL byte and cannot be passed to libc.
    #[error("user name contains a NUL byte")]
    NulName,
    /// The process was not privileged enough to switch to the target user.
    #[error("cannot drop privileges to {user:?}: the process is not root (euid {euid})")]
    NotRoot {
        /// Target user name.
        user: String,
        /// Effective user ID at the time of the attempt.
        euid: u32,
    },
    /// A setuid/setgid/initgroups call failed.
    #[error("cannot drop privileges to {user:?}: {source}")]
    Drop {
        /// Target user name.
        user: String,
        /// Underlying system error.
        #[source]
        source: Errno,
    },
    /// The kernel did not apply the requested IDs.
    #[error("privilege drop to {user:?} did not take effect (uid {uid}, gid {gid})")]
    NotApplied {
        /// Target user name.
        user: String,
        /// Effective user ID after the drop.
        uid: u32,
        /// Effective group ID after the drop.
        gid: u32,
    },
    /// A path could not be inspected before changing its ownership.
    #[error("cannot inspect {path}: {source}")]
    Inspect {
        /// Path that could not be inspected.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A file or socket could not be handed to the target user.
    #[error("cannot change ownership of {path} to {user:?}: {source}")]
    Chown {
        /// Path whose ownership could not be changed.
        path: PathBuf,
        /// Target user name.
        user: String,
        /// Underlying system error.
        #[source]
        source: Errno,
    },
    /// A path that would be handed to the target user has an unsafe type.
    #[error("refusing to change ownership of {path}: {reason}")]
    UnsafePath {
        /// Path that was rejected.
        path: PathBuf,
        /// Why the path was rejected.
        reason: &'static str,
    },
}

/// The account the daemon switches to after startup.
#[derive(Debug, Clone)]
pub(crate) struct TargetUser {
    /// Name in the form libc expects for `initgroups`.
    name: CString,
    /// Name used in diagnostics.
    display: String,
    /// User ID to switch to.
    uid: Uid,
    /// Primary group ID to switch to.
    gid: Gid,
}

/// Replace the process supplementary group list with the groups for `name`.
///
/// `nix` exposes this on most Unix targets but omits it on Apple platforms,
/// where libc takes a `c_int` group argument instead of `gid_t`.
fn initgroups(name: &CString, gid: Gid) -> Result<(), Errno> {
    #[cfg(not(target_vendor = "apple"))]
    {
        nix::unistd::initgroups(name, gid)
    }
    #[cfg(target_vendor = "apple")]
    {
        initgroups_apple(name, gid)
    }
}

/// Apple-platform `initgroups` with the `c_int` group argument nix omits.
#[cfg(target_vendor = "apple")]
#[expect(
    unsafe_code,
    reason = "single libc initgroups call on a valid CString; see SAFETY comment"
)]
fn initgroups_apple(name: &CString, gid: Gid) -> Result<(), Errno> {
    // Darwin takes an `int` base group, so reject a GID that does not fit
    // rather than silently wrapping it to a negative value.
    let group = libc::c_int::try_from(gid.as_raw()).map_err(|_| Errno::EINVAL)?;
    // SAFETY: `name` is a valid NUL-terminated C string and `group` is a
    // plain integer with no pointer provenance.
    let result = unsafe { libc::initgroups(name.as_ptr(), group) };
    if result == 0 {
        Ok(())
    } else {
        Err(Errno::last())
    }
}

impl TargetUser {
    /// Resolve a configured user name through the system user database.
    ///
    /// # Errors
    ///
    /// Returns [`PrivilegeError::UnknownUser`] when the name does not exist and
    /// [`PrivilegeError::Lookup`] when the lookup itself fails.
    pub(crate) fn resolve(name: &str) -> Result<Self, PrivilegeError> {
        let user = User::from_name(name)
            .map_err(|source| PrivilegeError::Lookup {
                user: name.to_owned(),
                source,
            })?
            .ok_or_else(|| PrivilegeError::UnknownUser(name.to_owned()))?;
        // The user database cannot contain NUL bytes, so this only fails for
        // a corrupted entry. Treat it as a lookup failure rather than panicking.
        let name = CString::new(user.name.clone()).map_err(|_| PrivilegeError::NulName)?;
        Ok(Self {
            name,
            display: user.name,
            uid: user.uid,
            gid: user.gid,
        })
    }

    /// The name used in logs and error messages.
    pub(crate) fn display_name(&self) -> &str {
        &self.display
    }

    /// Whether the target account is root and therefore grants no reduction.
    pub(crate) fn is_root(&self) -> bool {
        self.uid.is_root()
    }

    /// The target account's numeric user ID.
    pub(crate) fn uid(&self) -> u32 {
        self.uid.as_raw()
    }

    /// Change `path` to be owned by the target user and group.
    ///
    /// Already-owned paths are left alone, so this also works when the daemon
    /// starts as the target user without root. Symbolic links are rejected and
    /// the ownership call itself does not follow links: an unprivileged user
    /// who can replace the anchor file must not be able to direct a root
    /// `chown` at another file such as `/etc/shadow`.
    ///
    /// # Errors
    ///
    /// Returns [`PrivilegeError::Inspect`] when the metadata cannot be read,
    /// [`PrivilegeError::UnsafePath`] for a symlink or an unexpected file type,
    /// and [`PrivilegeError::Chown`] when the ownership change fails.
    pub(crate) fn ensure_owner(&self, path: &Path) -> Result<(), PrivilegeError> {
        let metadata =
            std::fs::symlink_metadata(path).map_err(|source| PrivilegeError::Inspect {
                path: path.to_path_buf(),
                source,
            })?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return Err(PrivilegeError::UnsafePath {
                path: path.to_path_buf(),
                reason: "is a symbolic link",
            });
        }
        if !file_type.is_file() && !file_type.is_socket() {
            return Err(PrivilegeError::UnsafePath {
                path: path.to_path_buf(),
                reason: "is not a regular file or socket",
            });
        }
        if metadata.uid() == self.uid.as_raw() && metadata.gid() == self.gid.as_raw() {
            return Ok(());
        }
        nix::unistd::fchownat(
            AT_FDCWD,
            path,
            Some(self.uid),
            Some(self.gid),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|source| PrivilegeError::Chown {
            path: path.to_path_buf(),
            user: self.display.clone(),
            source,
        })
    }

    /// Permanently switch the process to the target user and group.
    ///
    /// Supplementary groups are replaced with the target user's groups, then
    /// the primary group and user IDs are set. The effective IDs are verified
    /// before returning so the daemon never continues as root after a failed
    /// or partial switch.
    ///
    /// Calling this when the process already runs as the target user is a
    /// no-op, which keeps `username` usable in a container that already runs
    /// unprivileged.
    ///
    /// # Errors
    ///
    /// Returns [`PrivilegeError::NotRoot`] when a switch is required but the
    /// process is not root, [`PrivilegeError::Drop`] when a system call fails,
    /// and [`PrivilegeError::NotApplied`] when the effective IDs do not match
    /// the target.
    pub(crate) fn drop_privileges(&self) -> Result<(), PrivilegeError> {
        let euid = Uid::effective();
        let egid = Gid::effective();
        if euid == self.uid && egid == self.gid {
            return Ok(());
        }
        if !euid.is_root() {
            return Err(PrivilegeError::NotRoot {
                user: self.display.clone(),
                euid: euid.as_raw(),
            });
        }

        let drop = |source| PrivilegeError::Drop {
            user: self.display.clone(),
            source,
        };
        initgroups(&self.name, self.gid).map_err(drop)?;
        nix::unistd::setgid(self.gid).map_err(drop)?;
        nix::unistd::setuid(self.uid).map_err(drop)?;

        let uid = Uid::effective();
        let gid = Gid::effective();
        if uid != self.uid || gid != self.gid {
            return Err(PrivilegeError::NotApplied {
                user: self.display.clone(),
                uid: uid.as_raw(),
                gid: gid.as_raw(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use nix::errno::Errno;
    use nix::unistd::{Gid, Uid, User};

    use super::{PrivilegeError, TargetUser};

    fn current_user() -> User {
        User::from_uid(Uid::effective())
            .expect("lookup current user")
            .expect("current user has a passwd entry")
    }

    fn target_user(name: &str, uid: u32, gid: u32) -> TargetUser {
        TargetUser {
            name: CString::new(name).expect("test user name"),
            display: name.to_owned(),
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(gid),
        }
    }

    #[test]
    fn resolves_the_current_user() {
        let user = current_user();
        let target = TargetUser::resolve(&user.name).expect("resolve current user");
        assert_eq!(target.uid, user.uid);
        assert_eq!(target.uid(), user.uid.as_raw());
        assert_eq!(target.gid, user.gid);
        assert_eq!(target.display_name(), user.name);
    }

    #[test]
    fn unknown_user_is_rejected() {
        let name = format!("dns-rs-no-such-user-{}", std::process::id());
        let error = TargetUser::resolve(&name).expect_err("unknown user");
        assert!(matches!(&error, PrivilegeError::UnknownUser(_)));
        assert!(error.to_string().contains(&name));
    }

    #[test]
    fn dropping_to_the_current_user_is_a_noop() {
        let target = target_user("self", Uid::effective().as_raw(), Gid::effective().as_raw());
        target.drop_privileges().expect("no-op drop");
    }

    #[test]
    fn ensure_owner_accepts_an_already_owned_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("state");
        fs::write(&path, b"state").expect("write state");
        let metadata = fs::metadata(&path).expect("metadata");
        let target = target_user("self", metadata.uid(), metadata.gid());
        target.ensure_owner(&path).expect("already owned");
    }

    #[test]
    fn root_target_is_detected() {
        assert!(target_user("root", 0, 0).is_root());
        assert!(!target_user("nobody", u32::MAX - 1, u32::MAX - 1).is_root());
    }

    #[test]
    fn unprivileged_switch_to_another_user_is_rejected() {
        let target = target_user("dns-rs-other-user", u32::MAX - 1, u32::MAX - 1);
        let error = target
            .drop_privileges()
            .expect_err("switch must be rejected");
        assert!(matches!(&error, PrivilegeError::NotRoot { .. }));
        assert!(error.to_string().contains("dns-rs-other-user"));
        assert!(error.to_string().contains("not root"));
    }

    #[test]
    fn ensure_owner_reports_missing_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("missing");
        let target = target_user("dns-rs", u32::MAX - 1, u32::MAX - 1);
        let error = target.ensure_owner(&path).expect_err("missing path");
        assert!(matches!(&error, PrivilegeError::Inspect { .. }));
        assert!(error.to_string().contains("cannot inspect"));
        assert!(error.to_string().contains(&path.display().to_string()));
    }

    #[test]
    fn ensure_owner_rejects_symlinks() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target_path = directory.path().join("target");
        fs::write(&target_path, b"state").expect("write target");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target_path, &link).expect("symlink");
        let metadata = fs::metadata(&target_path).expect("metadata");
        let target = target_user("self", metadata.uid(), metadata.gid());

        let error = target
            .ensure_owner(&link)
            .expect_err("symlink must be rejected");

        assert!(matches!(&error, PrivilegeError::UnsafePath { .. }));
        assert!(error.to_string().contains("symbolic link"));
        assert_eq!(
            fs::metadata(&target_path).expect("metadata").uid(),
            metadata.uid(),
            "the symlink target must not be touched"
        );
    }

    #[test]
    fn ensure_owner_rejects_directories() {
        let directory = tempfile::tempdir().expect("tempdir");
        let metadata = fs::metadata(directory.path()).expect("metadata");
        let target = target_user("self", metadata.uid(), metadata.gid());

        let error = target
            .ensure_owner(directory.path())
            .expect_err("directories must be rejected");

        assert!(matches!(&error, PrivilegeError::UnsafePath { .. }));
        assert!(error.to_string().contains("not a regular file or socket"));
    }

    #[test]
    fn ensure_owner_reports_chown_failure_without_root() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("state");
        fs::write(&path, b"state").expect("write state");
        let target = target_user("dns-rs-other-user", u32::MAX - 1, u32::MAX - 1);
        let error = target.ensure_owner(&path).expect_err("chown must fail");
        assert!(matches!(&error, PrivilegeError::Chown { .. }));
        assert!(error.to_string().contains("cannot change ownership"));
        assert!(error.to_string().contains("dns-rs-other-user"));
    }

    #[test]
    fn privilege_errors_have_actionable_messages() {
        let source = std::io::Error::other("test failure");
        let cases = [
            (
                PrivilegeError::UnknownUser("missing".to_owned()),
                "does not exist",
            ),
            (
                PrivilegeError::Lookup {
                    user: "missing".to_owned(),
                    source: Errno::EIO,
                },
                "cannot resolve user",
            ),
            (PrivilegeError::NulName, "NUL byte"),
            (
                PrivilegeError::NotRoot {
                    user: "other".to_owned(),
                    euid: 1000,
                },
                "not root",
            ),
            (
                PrivilegeError::Drop {
                    user: "other".to_owned(),
                    source: Errno::EPERM,
                },
                "cannot drop privileges",
            ),
            (
                PrivilegeError::NotApplied {
                    user: "other".to_owned(),
                    uid: 1000,
                    gid: 1000,
                },
                "did not take effect",
            ),
            (
                PrivilegeError::Inspect {
                    path: Path::new("/tmp/state").to_path_buf(),
                    source,
                },
                "cannot inspect",
            ),
            (
                PrivilegeError::UnsafePath {
                    path: Path::new("/tmp/state").to_path_buf(),
                    reason: "is a symbolic link",
                },
                "refusing to change ownership",
            ),
            (
                PrivilegeError::Chown {
                    path: Path::new("/tmp/state").to_path_buf(),
                    user: "other".to_owned(),
                    source: Errno::EPERM,
                },
                "cannot change ownership",
            ),
        ];

        for (error, fragment) in cases {
            assert!(
                error.to_string().contains(fragment),
                "expected {fragment:?} in {error}"
            );
        }
    }
}
