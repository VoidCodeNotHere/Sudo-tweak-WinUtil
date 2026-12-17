use std::collections::{BTreeMap, HashSet};
use sysinfo::{Pid, ProcessesToUpdate, System};

use crate::shield;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time: u64,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ProcessGroup {
    pub key: String,
    pub name: String,
    pub count: usize,
    pub memory_mb: f64,
    pub protected: bool,
    pub keep: bool,
    pub instances: Vec<ProcessIdentity>,
}

#[derive(Clone, Debug, Default)]
pub struct TerminateReport {
    pub killed_count: usize,
    pub vanished_count: usize,
    pub pid_reused_count: usize,
    pub protected_count: usize,
    pub failed: Vec<(String, u32)>,
}

pub struct ProcessManager {
    system: System,
    self_pid: u32,
}

impl ProcessManager {
    pub fn new() -> Result<Self, String> {
        let system = System::new().map_err(|e| e.to_string())?;
        Ok(Self {
            system,
            self_pid: std::process::id(),
        })
    }

    pub fn scan(&mut self, previous_keep: Option<&HashSet<String>>) -> Vec<ProcessGroup> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);

        let mut grouped: BTreeMap<String, ProcessGroup> = BTreeMap::new();

        for (pid, process) in self.system.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 == self.self_pid {
                continue;
            }

            let name = process.name().to_string_lossy().into_owned();
            if name.is_empty() {
                continue;
            }

            let key = name.to_ascii_lowercase();
            let mem_mb = process.memory() as f64 / (1024.0 * 1024.0);
            let is_prot = shield::is_protected(&name);
            let identity = ProcessIdentity {
                pid: pid_u32,
                start_time: process.start_time(),
                name: name.clone(),
            };

            grouped
                .entry(key.clone())
                .and_modify(|g| {
                    g.count += 1;
                    g.memory_mb += mem_mb;
                    g.instances.push(identity.clone());
                })
                .or_insert_with(|| {
                    let keep = if is_prot {
                        true
                    } else if let Some(prev) = previous_keep {
                        prev.contains(&key)
                    } else {
                        true
                    };

                    ProcessGroup {
                        key,
                        name,
                        count: 1,
                        memory_mb: mem_mb,
                        protected: is_prot,
                        keep,
                        instances: vec![identity],
                    }
                });
        }

        let mut list: Vec<ProcessGroup> = grouped.into_values().collect();
        list.sort_by(|a, b| {
            a.protected.cmp(&b.protected).then_with(|| {
                b.memory_mb
                    .partial_cmp(&a.memory_mb)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        list
    }

    /// Terminates only the exact previewed process instances (`pid` + `start_time` + `name`).
    /// Newly spawned processes not present in `targets` are never touched.
    pub fn terminate_targets(&mut self, targets: &[ProcessIdentity]) -> TerminateReport {
        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let mut report = TerminateReport::default();

        for target in targets {
            if target.pid == self.self_pid {
                report.protected_count += 1;
                continue;
            }
            if shield::is_protected(&target.name) {
                report.protected_count += 1;
                continue;
            }

            let pid = Pid::from_u32(target.pid);
            let Some(process) = self.system.process(pid) else {
                report.vanished_count += 1;
                continue;
            };

            let live_name = process.name().to_string_lossy();
            let live_start = process.start_time();
            if live_start != target.start_time || !live_name.eq_ignore_ascii_case(&target.name) {
                report.pid_reused_count += 1;
                continue;
            }
            if shield::is_protected(&live_name) {
                report.protected_count += 1;
                continue;
            }

            if process.kill() {
                report.killed_count += 1;
            } else {
                report.failed.push((target.name.clone(), target.pid));
            }
        }

        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_equality_distinguishes_pid_reuse() {
        let a = ProcessIdentity {
            pid: 4242,
            start_time: 1000,
            name: "notepad.exe".to_string(),
        };
        let b = ProcessIdentity {
            pid: 4242,
            start_time: 1001,
            name: "notepad.exe".to_string(),
        };
        assert_ne!(a, b);
    }
}