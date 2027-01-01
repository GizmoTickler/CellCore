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
    dir_path: PathBuf,
    path: PathBuf,
}

fn verify_directory(directory: &File, dir_path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let locked = directory.metadata()?;
    if locked.nlink() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "budget directory unlinked",
        ));
    }
    let current = std::fs::symlink_metadata(dir_path)?;
    if !current.is_dir() || (current.dev(), current.ino()) != (locked.dev(), locked.ino()) {
        return Err(io::Error::other("budget directory displaced"));
    }
    Ok(())
}

impl FileJournal {
    pub(super) fn lock_budget_directory(directory: &Path) -> io::Result<Self> {
        // A lock on the checkpoint itself would be lost at atomic replacement.
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        handle.try_lock()?;
        verify_directory(&handle, directory)?;
        Ok(Self {
            directory: handle,
            dir_path: directory.to_path_buf(),
            path: directory.join("assurance-budget.v1"),
        })
    }

    fn verify_directory(&self) -> io::Result<()> {
        verify_directory(&self.directory, &self.dir_path)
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
        self.verify_directory()?;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.verify_directory()?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != 40 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = [0; 40];
        file.read_exact(&mut bytes)?;
        self.verify_directory()?;
        Checkpoint::decode(&bytes)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn commit(&mut self, next: Checkpoint) -> io::Result<()> {
        self.verify_directory()?;
        crate::state::atomic_write(&self.path, &next.encode(), 0o600).map_err(io::Error::other)?;
        self.verify_directory()?;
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
        Family, Generation, Verdict,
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

    #[test]
    fn v7_03_displaced_directory_blocks_prepaid_and_new_reservations() {
        const DAY: u64 = 86_400_000;
        let (a, p) = fixture();
        // Scenario 1: displace directory after committing prepaid block (even with copied checkpoint).
        {
            let sb = TestSandbox::new("budget_displaced_copy");
            let active = sb.root.join("budget");
            let moved = sb.root.join("budget-moved");
            fs::create_dir(&active).unwrap();
            let journal = FileJournal::lock_budget_directory(&active).unwrap();
            let mut l = Ledger::restore(0, 32_768, journal).unwrap();
            let t1 = l.admit(DAY, Some(a), a.target, Some(p)).unwrap();
            assert_eq!(l.finish(t1, DAY + 1, Some(p), Some(a), Some(true)), Verdict::Verified);
            let t2 = l.admit(DAY + 2, Some(a), a.target, Some(p)).unwrap();
            assert_eq!(l.finish(t2, DAY + 3, Some(p), Some(a), Some(true)), Verdict::Verified);
            // Commit a fresh block so prepaid credit remains (2048 - 1024 = 1024).
            let t3 = l.admit(DAY + 4, Some(a), a.target, Some(p)).unwrap();
            assert_eq!(l.finish(t3, DAY + 5, Some(p), Some(a), Some(true)), Verdict::Verified);

            // Displace directory and plant an identical checkpoint in the replacement dir.
            let bytes = fs::read(active.join("assurance-budget.v1")).unwrap();
            fs::rename(&active, &moved).unwrap();
            fs::create_dir(&active).unwrap();
            fs::write(active.join("assurance-budget.v1"), &bytes).unwrap();

            assert_eq!(l.admit(DAY + 6, Some(a), a.target, Some(p)), Err(Denied::Storage));

            // Even swapping the original directory back does not revive the compromised ledger.
            fs::remove_dir_all(&active).unwrap();
            fs::rename(&moved, &active).unwrap();
            assert_eq!(l.admit(DAY + 7, Some(a), a.target, Some(p)), Err(Denied::Storage));
        }

        // Scenario 2: displace directory before first commit (no checkpoint yet), and symlink replace.
        {
            let sb = TestSandbox::new("budget_displaced_empty");
            let active = sb.root.join("budget");
            let moved = sb.root.join("budget-moved");
            fs::create_dir(&active).unwrap();
            let journal = FileJournal::lock_budget_directory(&active).unwrap();
            let mut l = Ledger::restore(0, 32_768, journal).unwrap();
            fs::rename(&active, &moved).unwrap();
            symlink(&moved, &active).unwrap();
            assert_eq!(l.admit(DAY, Some(a), a.target, Some(p)), Err(Denied::Storage));
            assert!(!moved.join("assurance-budget.v1").exists());
        }
    }

    #[test]
    fn v7_03_external_checkpoint_tamper_blocks_prepaid_admissions() {
        const DAY: u64 = 86_400_000;
        let sb = TestSandbox::new("budget_tamper");
        let sb_forged = TestSandbox::new("budget_tamper_src");
        let (a, p) = fixture();
        let forged_journal = FileJournal::lock_budget_directory(&sb_forged.root).unwrap();
        let forged_file = forged_journal.path.clone();
        let mut l_src = Ledger::restore(0, 65_536, forged_journal).unwrap();
        let _ = l_src.admit(DAY, Some(a), a.target, Some(p)).unwrap();
        let forged_bytes = fs::read(&forged_file).unwrap();
        drop(l_src);

        let journal = FileJournal::lock_budget_directory(&sb.root).unwrap();
        let file = journal.path.clone();
        let mut l = Ledger::restore(0, 32_768, journal).unwrap();
        let t1 = l.admit(DAY, Some(a), a.target, Some(p)).unwrap();
        assert_eq!(l.finish(t1, DAY + 1, Some(p), Some(a), Some(true)), Verdict::Verified);

        // Tamper on-disk checkpoint to another valid checkpoint while prepaid credit remains.
        crate::state::atomic_write(&file, &forged_bytes, 0o600).unwrap();
        assert_eq!(l.admit(DAY + 2, Some(a), a.target, Some(p)), Err(Denied::Storage));
        assert_eq!(l.admit(DAY + 3, Some(a), a.target, Some(p)), Err(Denied::Storage));
    }
}
