/// Enables Per-Monitor DPI Awareness V2 so `GetSystemMetrics` and `StretchBlt`
/// always see true physical screen pixels (fixes cropped/blurry capture at 125%/150% Windows scaling).
#[cfg(windows)]
pub fn enable_dpi_awareness() {
    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
    const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
    #[link(name = "user32")]
    extern "system" {
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
        fn SetProcessDPIAware() -> i32;
    }
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            SetProcessDPIAware();
        }
    }
}

#[cfg(not(windows))]
pub fn enable_dpi_awareness() {}

/// Lowers client process priority to `BELOW_NORMAL_PRIORITY_CLASS` so background
/// capture/networking never interferes with foreground applications or games.
#[cfg(windows)]
pub fn lower_process_priority() {
    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetPriorityClass(h_process: isize, dw_priority_class: u32) -> i32;
    }
    unsafe {
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    }
}

#[cfg(not(windows))]
pub fn lower_process_priority() {}

/// Zero-allocation Windows system telemetry (RAM used MB + real CPU% via GetSystemTimes).
#[derive(Default)]
pub struct CpuSampler {
    prev_idle: u64,
    prev_total: u64,
}

impl CpuSampler {
    pub fn sample_percent(&mut self) -> u8 {
        #[cfg(windows)]
        {
            #[repr(C)]
            #[allow(non_snake_case, clippy::upper_case_acronyms)]
            struct FILETIME {
                dwLowDateTime: u32,
                dwHighDateTime: u32,
            }

            #[link(name = "kernel32")]
            extern "system" {
                fn GetSystemTimes(
                    lpIdleTime: *mut FILETIME,
                    lpKernelTime: *mut FILETIME,
                    lpUserTime: *mut FILETIME,
                ) -> i32;
            }

            fn ft_to_u64(ft: &FILETIME) -> u64 {
                ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
            }

            let mut idle = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut kernel = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut user = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };

            let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
            if ok == 0 {
                return 0;
            }
            let idle_u = ft_to_u64(&idle);
            let total_u = ft_to_u64(&kernel).saturating_add(ft_to_u64(&user));

            if self.prev_total == 0 {
                self.prev_idle = idle_u;
                self.prev_total = total_u;
                return 0;
            }

            let d_idle = idle_u.saturating_sub(self.prev_idle);
            let d_total = total_u.saturating_sub(self.prev_total);
            self.prev_idle = idle_u;
            self.prev_total = total_u;

            if d_total == 0 {
                return 0;
            }
            let busy = d_total.saturating_sub(d_idle);
            ((busy * 100) / d_total).min(100) as u8
        }
        #[cfg(not(windows))]
        {
            0
        }
    }
}

#[cfg(windows)]
pub fn system_memory_used_mb() -> u32 {
    #[repr(C)]
    #[allow(non_snake_case, clippy::upper_case_acronyms)]
    struct MEMORYSTATUSEX {
        dwLength: u32,
        dwMemoryLoad: u32,
        ullTotalPhys: u64,
        ullAvailPhys: u64,
        ullTotalPageFile: u64,
        ullAvailPageFile: u64,
        ullTotalVirtual: u64,
        ullAvailVirtual: u64,
        ullAvailExtendedVirtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lpBuffer: *mut MEMORYSTATUSEX) -> i32;
    }

    let mut stat = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };

    unsafe {
        if GlobalMemoryStatusEx(&mut stat) != 0 {
            let used = stat.ullTotalPhys.saturating_sub(stat.ullAvailPhys);
            (used / (1024 * 1024)) as u32
        } else {
            0
        }
    }
}

#[cfg(not(windows))]
pub fn system_memory_used_mb() -> u32 {
    0
}
