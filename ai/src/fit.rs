//! Approximate local-model fit estimates (AI_PROVIDERS.md §5).
//! These are estimates, not measurements; the UI says so.

use hound_types::ai::{FitVerdict, HardwareInfo, ModelFit, ModelInfo};

const GB: u64 = 1024 * 1024 * 1024;

/// Runtime overhead on top of the weights: KV cache for ~8k context + buffers.
fn with_overhead(weights: u64) -> u64 {
    weights + weights / 5 + GB / 2
}

pub fn verdict(hw: &HardwareInfo, need: u64) -> (FitVerdict, String) {
    let vram = hw
        .gpus
        .iter()
        .filter_map(|g| g.vram_bytes)
        .max()
        .unwrap_or(0);
    let ram = hw.ram_total_bytes;
    if vram > 0 && need <= vram * 9 / 10 {
        (FitVerdict::Gpu, "Expected to fit in GPU memory.".into())
    } else if vram > 0 && need <= vram * 9 / 10 + ram * 4 / 10 {
        (
            FitVerdict::Partial,
            "Expected to split between GPU and system memory — noticeably slower.".into(),
        )
    } else if need <= ram * 6 / 10 {
        (
            FitVerdict::Cpu,
            "Expected to run from system memory on the CPU — slow.".into(),
        )
    } else {
        (
            FitVerdict::TooLarge,
            "Not expected to fit in this computer's memory.".into(),
        )
    }
}

/// Fit of models already installed in the local runtime (sizes reported by the runtime).
pub fn installed_fits(hw: &HardwareInfo, models: &[ModelInfo]) -> Vec<ModelFit> {
    models
        .iter()
        .filter_map(|m| {
            let size = m.size_bytes?;
            let need = with_overhead(size);
            let (v, note) = verdict(hw, need);
            Some(ModelFit {
                label: m.name.clone(),
                estimated_bytes: need,
                verdict: v,
                note,
                installed: true,
            })
        })
        .collect()
}

/// Size-class guidance for 4-bit quantized models (weights ≈ 0.6 bytes/parameter).
pub fn size_classes(hw: &HardwareInfo) -> Vec<ModelFit> {
    [
        (3.0, "~3B parameters, 4-bit"),
        (8.0, "~7–8B parameters, 4-bit"),
        (14.0, "~14B parameters, 4-bit"),
        (32.0, "~32B parameters, 4-bit"),
    ]
    .iter()
    .map(|(b, label)| {
        let weights = (b * 0.6 * GB as f64) as u64;
        let need = with_overhead(weights);
        let (v, note) = verdict(hw, need);
        ModelFit {
            label: (*label).into(),
            estimated_bytes: need,
            verdict: v,
            note,
            installed: false,
        }
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::ai::GpuInfo;

    fn hw(ram_gb: u64, vram_gb: Option<u64>) -> HardwareInfo {
        HardwareInfo {
            ram_total_bytes: ram_gb * GB,
            cpu_threads: 8,
            gpus: vram_gb
                .map(|v| {
                    vec![GpuInfo {
                        name: "gpu".into(),
                        vram_bytes: Some(v * GB),
                    }]
                })
                .unwrap_or_default(),
        }
    }

    #[test]
    fn verdicts_scale_with_memory() {
        let classes = size_classes(&hw(16, Some(6)));
        let v: Vec<FitVerdict> = classes.iter().map(|c| c.verdict).collect();
        // 6 GB VRAM: ~3B fits; ~8B (≈6.3 GB with overhead) needs partial offload in this conservative estimate.
        assert_eq!(
            v,
            [
                FitVerdict::Gpu,
                FitVerdict::Partial,
                FitVerdict::Partial,
                FitVerdict::TooLarge
            ]
        );
        let cpu_only: Vec<FitVerdict> = size_classes(&hw(16, None))
            .iter()
            .map(|c| c.verdict)
            .collect();
        assert_eq!(cpu_only[0], FitVerdict::Cpu, "no GPU never claims GPU fit");
    }

    #[test]
    fn installed_models_without_size_are_skipped() {
        let m = vec![
            ModelInfo {
                name: "a".into(),
                size_bytes: Some(2 * GB),
                parameter_size: None,
                quantization: None,
            },
            ModelInfo {
                name: "b".into(),
                size_bytes: None,
                parameter_size: None,
                quantization: None,
            },
        ];
        assert_eq!(installed_fits(&hw(16, Some(6)), &m).len(), 1);
    }
}
