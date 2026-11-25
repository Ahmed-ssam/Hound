//! Host resource probe: CPU/RAM snapshots and GPU/VRAM detection for
//! local-model recommendations (docs/architecture/AI_PROVIDERS.md §5).
#![forbid(unsafe_code)]

use hound_types::ai::{GpuInfo, HardwareInfo};
use hound_types::system::SystemSnapshot;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Static hardware facts used for model recommendations.
pub fn hardware() -> HardwareInfo {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_cpu_all();
    HardwareInfo {
        ram_total_bytes: sys.total_memory(),
        cpu_threads: sys.cpus().len() as u32,
        gpus: gpus(),
    }
}

/// GPUs from the Windows display-adapter class key. `HardwareInformation.qwMemorySize`
/// is the driver-reported dedicated memory (accurate above 4 GB, unlike WMI's AdapterRAM).
#[cfg(windows)]
pub fn gpus() -> Vec<GpuInfo> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    const CLASS: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let Ok(class) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(CLASS) else {
        return vec![];
    };
    let mut out: Vec<GpuInfo> = Vec::new();
    for name in class
        .enum_keys()
        .flatten()
        .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
    {
        let Ok(k) = class.open_subkey(&name) else {
            continue;
        };
        let Ok(desc) = k.get_value::<String, _>("DriverDesc") else {
            continue;
        };
        if desc.contains("Microsoft Basic") || desc.contains("Remote Display") {
            continue;
        }
        let vram = k
            .get_value::<u64, _>("HardwareInformation.qwMemorySize")
            .ok()
            .or_else(|| {
                k.get_value::<u32, _>("HardwareInformation.MemorySize")
                    .ok()
                    .map(u64::from)
            })
            .filter(|v| *v > 0);
        if !out.iter().any(|g| g.name == desc) {
            out.push(GpuInfo {
                name: desc,
                vram_bytes: vram,
            });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn gpus() -> Vec<GpuInfo> {
    // Linux/macOS detection arrives with those platforms (roadmap).
    vec![]
}

pub struct Probe {
    sys: System,
    pid: Option<Pid>,
}

impl Default for Probe {
    fn default() -> Self {
        Self::new()
    }
}

impl Probe {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        Self {
            sys,
            pid: sysinfo::get_current_pid().ok(),
        }
    }

    /// Refresh and return a snapshot. CPU usage is measured since the previous
    /// call, so the first call after start-up may read 0.
    pub fn snapshot(&mut self) -> SystemSnapshot {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let mut process_mem = 0;
        if let Some(pid) = self.pid {
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                true,
                ProcessRefreshKind::nothing().with_memory(),
            );
            process_mem = self.sys.process(pid).map_or(0, |p| p.memory());
        }
        let cpus = self.sys.cpus();
        SystemSnapshot {
            os: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_owned()),
            cpu_brand: cpus
                .first()
                .map(|c| c.brand().trim().to_owned())
                .unwrap_or_default(),
            cpu_cores: cpus.len() as u32,
            cpu_usage: self.sys.global_cpu_usage(),
            mem_total_bytes: self.sys.total_memory(),
            mem_used_bytes: self.sys.used_memory(),
            process_mem_bytes: process_mem,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reports_plausible_values() {
        let mut p = Probe::new();
        let s = p.snapshot();
        assert!(s.cpu_cores >= 1);
        assert!(s.mem_total_bytes > 0);
        assert!(s.mem_used_bytes <= s.mem_total_bytes);
        assert!((0.0..=100.0).contains(&s.cpu_usage));
        assert!(s.process_mem_bytes > 0, "own process memory is measurable");
    }
}
