use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PlatformAuditReport {
    pub iommu_groups: usize,
    pub iommu_cmdline_enabled: bool,
    pub iommu_active: bool,
    pub pci_total: usize,
    pub pci_iommu_bound: usize,
    pub unexpected_pci: Vec<String>,
    pub pci_clean: bool,
}

#[derive(Debug, Clone)]
struct AllowRule {
    vendor: u16,
    device: Option<u16>,
}

fn parse_hex_u16(s: &str) -> Option<u16> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(hex, 16).ok()
}

fn default_pci_allowlist() -> Vec<AllowRule> {
    vec![
        // Standard Intel chipsets / Q35 MCH / ICH9 / e1000
        AllowRule { vendor: 0x8086, device: None },
        // Red Hat / Virtio standard paravirtual devices (excluding ivshmem 0x1110 below)
        AllowRule { vendor: 0x1af4, device: None },
        // QEMU PCIe root ports / bridges
        AllowRule { vendor: 0x1b36, device: None },
        // Apple Virtualization.framework (Lima vz)
        AllowRule { vendor: 0x106b, device: None },
        // QEMU standard VGA display only (NOT 0x1234:0x11e8 QEMU edu DMA device)
        AllowRule { vendor: 0x1234, device: Some(0x1111) },
    ]
}

fn is_explicitly_denied(vendor: u16, device: u16) -> bool {
    // QEMU educational DMA device (edu) & shared-memory DMA test device (ivshmem)
    (vendor == 0x1234 && device == 0x11e8) || (vendor == 0x1af4 && device == 0x1110)
}

fn load_allowlist(path: Option<&Path>) -> Vec<AllowRule> {
    let Some(p) = path else {
        return default_pci_allowlist();
    };
    let Ok(content) = fs::read_to_string(p) else {
        return default_pci_allowlist();
    };
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((v_str, d_str)) = line.split_once(':') else {
            continue;
        };
        let Some(vendor) = parse_hex_u16(v_str) else {
            continue;
        };
        let d_trimmed = d_str.trim();
        let device = if d_trimmed == "*" {
            None
        } else {
            match parse_hex_u16(d_trimmed) {
                Some(d) => Some(d),
                None => continue,
            }
        };
        rules.push(AllowRule { vendor, device });
    }
    if rules.is_empty() {
        default_pci_allowlist()
    } else {
        rules
    }
}

fn rule_allows(rules: &[AllowRule], vendor: u16, device: u16, custom_list: bool) -> bool {
    if !custom_list && is_explicitly_denied(vendor, device) {
        return false;
    }
    rules.iter().any(|r| {
        r.vendor == vendor && match r.device {
            None => true,
            Some(d) => d == device,
        }
    })
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn audit_platform(allowlist_path: Option<&Path>) -> PlatformAuditReport {
    let custom_list = allowlist_path.is_some();
    let rules = load_allowlist(allowlist_path);

    let iommu_groups = fs::read_dir("/sys/kernel/iommu_groups")
        .map(|it| it.filter_map(Result::ok).count())
        .unwrap_or(0);

    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let iommu_cmdline_enabled = cmdline.split_whitespace().any(|tok| {
        tok == "intel_iommu=on" || tok == "amd_iommu=on" || tok == "iommu=force"
    });

    let iommu_active = iommu_groups > 0;

    let mut pci_total = 0usize;
    let mut pci_iommu_bound = 0usize;
    let mut unexpected_pci = Vec::new();

    if let Ok(entries) = fs::read_dir("/sys/bus/pci/devices") {
        let mut devs: Vec<_> = entries.filter_map(Result::ok).collect();
        devs.sort_by_key(|e| e.file_name());
        for entry in devs {
            let dev_path = entry.path();
            let bdf = entry.file_name().to_string_lossy().into_owned();
            let Some(v_str) = read_trimmed(&dev_path.join("vendor")) else {
                continue;
            };
            let Some(d_str) = read_trimmed(&dev_path.join("device")) else {
                continue;
            };
            let class_str = read_trimmed(&dev_path.join("class")).unwrap_or_else(|| "0x000000".to_string());
            let (Some(vendor), Some(device)) = (parse_hex_u16(&v_str), parse_hex_u16(&d_str)) else {
                continue;
            };
            pci_total += 1;
            if dev_path.join("iommu_group").exists() {
                pci_iommu_bound += 1;
            }
            if !rule_allows(&rules, vendor, device, custom_list) {
                unexpected_pci.push(format!(
                    "{bdf}({vendor:04x}:{device:04x}:class={class_str})"
                ));
            }
        }
    }

    let pci_clean = unexpected_pci.is_empty();

    PlatformAuditReport {
        iommu_groups,
        iommu_cmdline_enabled,
        iommu_active,
        pci_total,
        pci_iommu_bound,
        unexpected_pci,
        pci_clean,
    }
}

pub fn format_platform_audit(rep: &PlatformAuditReport) -> String {
    let status = if rep.iommu_active && rep.pci_clean {
        "PLATFORM_CLEAN"
    } else {
        "PLATFORM_UNSAFE"
    };
    let mut reasons = Vec::new();
    if !rep.iommu_active {
        reasons.push("IOMMU_INACTIVE");
    }
    if !rep.pci_clean {
        reasons.push("UNTRUSTED_PCI_DEVICE");
    }
    let reason_str = if reasons.is_empty() {
        "NONE".to_string()
    } else {
        reasons.join("|")
    };
    format!(
        "{status} iommu_active={} iommu_groups={} cmdline_iommu={} pci_total={} pci_iommu_bound={} pci_clean={} reasons={} unexpected=[{}]",
        if rep.iommu_active { 1 } else { 0 },
        rep.iommu_groups,
        if rep.iommu_cmdline_enabled { 1 } else { 0 },
        rep.pci_total,
        rep.pci_iommu_bound,
        if rep.pci_clean { 1 } else { 0 },
        reason_str,
        rep.unexpected_pci.join(",")
    )
}
