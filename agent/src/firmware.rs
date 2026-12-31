//! The BIOS password files of Lenovo machines, the think-lmi driver puts them into /sys.
//! Nothing gets decided in here. It reads and writes the files and says what came back

use std::{
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use nix::errno::Errno;
use tracing::debug;

/// Where think-lmi shows the settings of the firmware
pub const THINKLMI: &str = "/sys/class/firmware-attributes/thinklmi";

/// The kernel calls the supervisor password Admin
const ADMIN: &str = "authentication/Admin";

/// What the agent looks at before it changes anything. No password in here
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// A supervisor password (or certificate) is set. Read by the kernel at boot,
    /// so it is not up to date after a change
    pub supervisor_set: bool,
    /// `password` or `certificate`
    pub mechanism: String,
    pub min_length: usize,
    pub max_length: usize,
    /// A BIOS setting was changed since the last boot
    pub pending_reboot: bool,
    /// `Enable` or `Disable`. Not every model has this setting
    pub strong_password: Option<String>,
}

/// The answer of the firmware when it did not take the new password
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    AccessDenied,
    InvalidParameter,
    Busy,
    NotSupported,
    Other(String),
}

pub struct Firmware {
    root: PathBuf,
}

impl Firmware {
    /// `root` is `THINKLMI` on a real machine. The tests point it at a directory of their own
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Only reads
    pub fn status(&self) -> Result<Status, String> {
        let admin = self.root.join(ADMIN);
        if !admin.is_dir() {
            return Err(
                "This host has no Lenovo firmware password interface (think-lmi)".to_owned(),
            );
        }
        let attributes = self.root.join("attributes");

        let strong_password = attributes.join("StrongPassword");
        let strong_password = if strong_password.is_dir() {
            Some(read_text(&strong_password.join("current_value"))?)
        } else {
            None
        };

        Ok(Status {
            supervisor_set: read_text(&admin.join("is_enabled"))? == "1",
            mechanism: read_text(&admin.join("mechanism"))?,
            min_length: read_number(&admin.join("min_password_length"))?,
            max_length: read_number(&admin.join("max_password_length"))?,
            pending_reboot: read_text(&attributes.join("pending_reboot"))? == "1",
            strong_password,
        })
    }

    /// Hand the current password to the kernel. It only keeps it in memory for the next
    /// call, the firmware doesn't hear about it
    pub fn remember_current(&self, password: &str) -> Result<(), String> {
        write_attribute(&self.current_password(), password.as_bytes())
            .map_err(|err| format!("Could not hand the current BIOS password to the kernel: {err}"))
    }

    /// This is the write that talks to the firmware, it returns when the firmware answered.
    /// No retry in here, a second try with a wrong password is nothing to do on your own
    pub fn set_new(&self, password: &str) -> Result<(), Refusal> {
        write_attribute(
            &self.root.join(ADMIN).join("new_password"),
            password.as_bytes(),
        )
        .map_err(|err| classify(&err))
    }

    /// Ask the kernel to drop the password from `remember_current`.
    /// The kernel refuses this if the minimum length is above 1. Not a problem, it is gone
    /// after a reboot anyway and nobody can read it back
    pub fn forget_current(&self) {
        if let Err(err) = write_attribute(&self.current_password(), b"\n") {
            debug!("The kernel keeps the current BIOS password until the next boot: {err}");
        }
    }

    fn current_password(&self) -> PathBuf {
        self.root.join(ADMIN).join("current_password")
    }
}

/// The driver (think-lmi.c) turns the answer of the firmware into an errno.
/// Has to look at the number, `ErrorKind` puts EACCES and EPERM into the same bucket
fn classify(err: &io::Error) -> Refusal {
    match err.raw_os_error().map(Errno::from_raw) {
        Some(Errno::EACCES) => Refusal::AccessDenied,
        Some(Errno::EINVAL) => Refusal::InvalidParameter,
        Some(Errno::EBUSY) => Refusal::Busy,
        Some(Errno::EOPNOTSUPP) => Refusal::NotSupported,
        _ => Refusal::Other(err.to_string()),
    }
}

/// The files all end with a newline
fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|content| content.trim().to_owned())
        .map_err(|err| format!("Could not read {}: {err}", path.display()))
}

fn read_number(path: &Path) -> Result<usize, String> {
    read_text(path)?
        .parse()
        .map_err(|err| format!("{} is not a number: {err}", path.display()))
}

/// Every write is its own message to the kernel, so all bytes go out in one write and
/// without a newline. No `create`, a typo in a path should be an error and not a new file
fn write_attribute(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
    let written = file.write(bytes)?;
    if written != bytes.len() {
        return Err(io::Error::other("the kernel did not take the whole value"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    /// A fake thinklmi directory with normal files, like on a machine with a supervisor password
    fn fake_sys() -> (TempDir, Firmware) {
        let dir = TempDir::new().unwrap();
        let admin = dir.path().join(ADMIN);
        let attributes = dir.path().join("attributes");
        fs::create_dir_all(&admin).unwrap();
        fs::create_dir_all(&attributes).unwrap();

        fs::write(admin.join("is_enabled"), "1\n").unwrap();
        fs::write(admin.join("mechanism"), "password\n").unwrap();
        fs::write(admin.join("min_password_length"), "0\n").unwrap();
        fs::write(admin.join("max_password_length"), "128\n").unwrap();
        fs::write(admin.join("current_password"), "").unwrap();
        fs::write(admin.join("new_password"), "").unwrap();
        fs::write(attributes.join("pending_reboot"), "0\n").unwrap();

        let firmware = Firmware::new(dir.path());
        (dir, firmware)
    }

    fn admin_file(dir: &TempDir, name: &str) -> PathBuf {
        dir.path().join(ADMIN).join(name)
    }

    #[test]
    fn reads_status() {
        let (dir, firmware) = fake_sys();
        assert_eq!(
            firmware.status().unwrap(),
            Status {
                supervisor_set: true,
                mechanism: "password".to_owned(),
                min_length: 0,
                max_length: 128,
                pending_reboot: false,
                strong_password: None,
            }
        );

        let strong_password = dir.path().join("attributes/StrongPassword");
        fs::create_dir_all(&strong_password).unwrap();
        // the setting is there but can't be read, that is not the same as not there
        firmware.status().unwrap_err();
        fs::write(strong_password.join("current_value"), "Enable\n").unwrap();
        assert_eq!(
            firmware.status().unwrap().strong_password.as_deref(),
            Some("Enable")
        );

        fs::write(admin_file(&dir, "is_enabled"), "0\n").unwrap();
        fs::write(dir.path().join("attributes/pending_reboot"), "1\n").unwrap();
        let status = firmware.status().unwrap();
        assert!(!status.supervisor_set);
        assert!(status.pending_reboot);
    }

    #[test]
    fn status_errors() {
        // every machine that is not a lenovo
        let empty = TempDir::new().unwrap();
        let err = Firmware::new(empty.path()).status().unwrap_err();
        assert!(err.contains("think-lmi"));

        let (dir, firmware) = fake_sys();
        fs::write(admin_file(&dir, "max_password_length"), "many\n").unwrap();
        assert!(firmware.status().unwrap_err().contains("not a number"));

        let (dir, firmware) = fake_sys();
        fs::remove_file(admin_file(&dir, "mechanism")).unwrap();
        assert!(firmware.status().unwrap_err().contains("mechanism"));
    }

    #[test]
    fn writes_passwords() {
        let (dir, firmware) = fake_sys();

        firmware.remember_current("abcdef").unwrap();
        assert_eq!(
            fs::read(admin_file(&dir, "current_password")).unwrap(),
            b"abcdef"
        );
        firmware.set_new("xyz").unwrap();
        assert_eq!(fs::read(admin_file(&dir, "new_password")).unwrap(), b"xyz");

        // shorter than what was in there before, nothing of the old value may stay
        firmware.forget_current();
        assert_eq!(
            fs::read(admin_file(&dir, "current_password")).unwrap(),
            b"\n"
        );
    }

    #[test]
    fn never_creates_files() {
        let (dir, firmware) = fake_sys();
        fs::remove_file(admin_file(&dir, "new_password")).unwrap();
        fs::remove_file(admin_file(&dir, "current_password")).unwrap();

        assert!(matches!(firmware.set_new("xyz"), Err(Refusal::Other(_))));
        let err = firmware.remember_current("secret-words").unwrap_err();
        assert!(!err.contains("secret-words"));
        firmware.forget_current();

        assert!(!admin_file(&dir, "new_password").exists());
        assert!(!admin_file(&dir, "current_password").exists());
    }

    #[test]
    fn classifies_errno() {
        let refusal = |errno: Errno| classify(&io::Error::from(errno));
        assert_eq!(refusal(Errno::EACCES), Refusal::AccessDenied);
        assert_eq!(refusal(Errno::EINVAL), Refusal::InvalidParameter);
        assert_eq!(refusal(Errno::EBUSY), Refusal::Busy);
        assert_eq!(refusal(Errno::EOPNOTSUPP), Refusal::NotSupported);
        // same ErrorKind as EACCES but it is what the driver uses for answers it doesn't know
        assert!(matches!(refusal(Errno::EPERM), Refusal::Other(_)));
        assert!(matches!(
            classify(&io::Error::other("no errno")),
            Refusal::Other(_)
        ));
    }
}
