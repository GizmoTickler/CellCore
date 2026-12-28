//! Blocking storage adapter for one ledger, not on the HTTP or probe hot path.
//! The parent must be an existing private directory outside config restores.
use cellcore_model::service_checks::{Checkpoint, Journal};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub(super) struct FileJournal {
    directory: File,
    path: PathBuf,
}

impl FileJournal {
    pub(super) fn lock_budget_directory(directory: &Path) -> io::Result<Self> {
        // A lock on the checkpoint itself would be lost at atomic replacement.
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        handle.try_lock()?;
        Ok(Self {
            directory: handle,
            path: directory.join("assurance-budget.v1"),
        })
    }
}

impl Drop for FileJournal {
    fn drop(&mut self) {
        // A concurrent fork can retain the same open file description
        // until exec. Release our lease when the owner actually stops.
        let _ = self.directory.unlock();
    }
}

impl Journal for FileJournal {
    type Error = io::Error;

    fn load(&self) -> io::Result<Option<Checkpoint>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != 40 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = [0; 40];
        file.read_exact(&mut bytes)?;
        Checkpoint::decode(&bytes)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn commit(&mut self, next: Checkpoint) -> io::Result<()> {
        crate::state::atomic_write(&self.path, &next.encode(), 0o600).map_err(io::Error::other)?;
        // The shared writer's directory sync is best-effort. Require its
        // success here before allowing any traffic against this reservation.
        self.directory.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::TestSandbox;
    use cellcore_model::{
        Family, Generation,
        service_checks::{Approval, Check, Denied, Ledger, Path as Bound, Target},
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    fn fixture() -> (Approval, Bound) {
        let target = Target {
            profile: 1,
            peer: "192.0.2.1:443".parse().unwrap(),
            interface: 7,
            check: Check::HttpsHead,
        };
        (
            Approval {
                target,
                deadline_ms: 1000,
                response_bytes: 512,
                wire_bytes: 1024,
            },
            Bound {
                generation: Generation {
                    boot_epoch: 1,
                    sim: 1,
                    bearer: 1,
                    mode: 1,
                },
                family: Family::V4,
                interface: 7,
            },
        )
    }

    #[test]
    fn v7_03_budget_duplicate_descriptor_cannot_extend_ownership() {
        let sb = TestSandbox::new("budget_inherited");
        let owner = FileJournal::lock_budget_directory(&sb.root).unwrap();
        let inherited = owner.directory.try_clone().unwrap();
        assert!(FileJournal::lock_budget_directory(&sb.root).is_err());
        drop(owner);
        let next = FileJournal::lock_budget_directory(&sb.root).unwrap();
        drop(inherited);
        assert!(FileJournal::lock_budget_directory(&sb.root).is_err());
        drop(next);
    }

    #[test]
    fn v7_03_file_budget_survives_restart_without_double_spend() {
        let sb = TestSandbox::new("budget_restart");
        let (a, p) = fixture();
        let journal = FileJournal::lock_budget_directory(&sb.root).unwrap();
        let file = journal.path.clone();
        let mut l = Ledger::restore(0, 1024, journal).unwrap();
        assert_eq!(l.admit(1, Some(a), a.target, Some(p)), Err(Denied::Budget));
        assert_eq!(
            l.admit(86_400_000, None, a.target, Some(p)),
            Err(Denied::Disabled)
        );
        assert!(!file.exists());
        let _unfinished = l.admit(86_400_001, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&file).unwrap().len(), 40);
        assert!(FileJournal::lock_budget_directory(&sb.root).is_err());
        drop(l);
        let mut l = Ledger::restore(
            0,
            1024,
            FileJournal::lock_budget_directory(&sb.root).unwrap(),
        )
        .unwrap();
        assert_eq!(l.admit(1, Some(a), a.target, Some(p)), Err(Denied::Budget));
        assert!(l.admit(86_400_000, Some(a), a.target, Some(p)).is_ok());
    }

    #[test]
    fn v7_03_file_budget_rejects_invalid_and_redirected_files() {
        let sb = TestSandbox::new("budget_invalid");
        let journal = FileJournal::lock_budget_directory(&sb.root).unwrap();
        for n in [0, 39, 40, 41, 4096] {
            crate::state::atomic_write(&journal.path, &vec![0; n], 0o600).unwrap();
            assert!(journal.load().is_err());
        }
        fs::remove_file(&journal.path).unwrap();
        symlink(sb.root.join("missing"), &journal.path).unwrap();
        assert!(matches!(
            Ledger::restore(0, 1024, journal),
            Err(Denied::Storage)
        ));
    }

    #[test]
    fn v7_03_file_budget_failed_replace_blocks_admission() {
        let sb = TestSandbox::new("budget_write_error");
        let journal = FileJournal::lock_budget_directory(&sb.root).unwrap();
        let file = journal.path.clone();
        let mut l = Ledger::restore(0, 1024, journal).unwrap();
        fs::create_dir(&file).unwrap();
        let (a, p) = fixture();
        assert_eq!(
            l.admit(86_400_000, Some(a), a.target, Some(p)),
            Err(Denied::Storage)
        );
        fs::remove_dir(&file).unwrap();
        assert_eq!(
            l.admit(86_400_001, Some(a), a.target, Some(p)),
            Err(Denied::Storage)
        );
        assert!(!file.exists());
    }
}
