/// Zero-dependency native Win32 first-run Pairing & Auto-Start dialog.
/// Keeps `remotet-client.exe` tiny (~3 MB) and ~7 MB RAM during 24/7 operation.
pub struct PairingDialogResult {
    pub manager_addr: String,
    pub pairing_code: String,
    pub display_name: String,
    pub group_name: String,
    pub enable_autostart: bool,
}

/// Registers or removes `RemoteTClient` in HKCU Run key for automatic startup on Windows login.
pub fn set_autostart(enable: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let status = if enable {
        std::process::Command::new("reg")
            .args([
                "add",
                key,
                "/v",
                "RemoteTClient",
                "/t",
                "REG_SZ",
                "/d",
                &format!("\"{exe_str}\""),
                "/f",
            ])
            .status()
    } else {
        std::process::Command::new("reg")
            .args(["delete", key, "/v", "RemoteTClient", "/f"])
            .status()
    };
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("reg.exe exited with {s}")),
        Err(e) => Err(format!("reg.exe failed: {e}")),
    }
}

#[cfg(windows)]
pub fn show_pairing_dialog(
    default_addr: &str,
    default_name: &str,
    default_group: &str,
) -> Option<PairingDialogResult> {
    win32_dlg::run_dialog(default_addr, default_name, default_group)
}

#[cfg(windows)]
pub fn show_error_box(title: &str, message: &str) {
    win32_dlg::show_error(title, message);
}

#[cfg(not(windows))]
pub fn show_error_box(_title: &str, _message: &str) {}

/// Silent single-instance mutex check used right after `--post-update` restart.
#[cfg(windows)]
pub fn acquire_single_instance_or_prompt_silent() -> Result<SingleInstanceGuard, ()> {
    win32_dlg::acquire_silent()
}

#[cfg(not(windows))]
pub fn acquire_single_instance_or_prompt_silent() -> Result<SingleInstanceGuard, ()> {
    Ok(SingleInstanceGuard { _handle: 0 })
}

/// Checks if another `remotet-client.exe` is already running via a Windows named mutex.
/// Returns `Ok(guard)` if this is the first instance, or `Err(user_wants_reconfigure)` if already running.
#[cfg(windows)]
pub fn acquire_single_instance_or_prompt() -> Result<SingleInstanceGuard, bool> {
    win32_dlg::acquire_or_prompt()
}

#[cfg(not(windows))]
pub fn acquire_single_instance_or_prompt() -> Result<SingleInstanceGuard, bool> {
    Ok(SingleInstanceGuard { _handle: 0 })
}

pub struct SingleInstanceGuard {
    _handle: isize,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h: isize) -> i32;
        }
        if self._handle != 0 {
            unsafe {
                CloseHandle(self._handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn show_pairing_dialog(
    _default_addr: &str,
    _default_name: &str,
    _default_group: &str,
) -> Option<PairingDialogResult> {
    None
}

#[cfg(windows)]
#[allow(non_snake_case, clippy::upper_case_acronyms)]
mod win32_dlg {
    use super::PairingDialogResult;
    use std::cell::RefCell;
    use std::ptr;

    const WS_OVERLAPPED: u32 = 0x00000000;
    const WS_CAPTION: u32 = 0x00C00000;
    const WS_SYSMENU: u32 = 0x00080000;
    const WS_VISIBLE: u32 = 0x10000000;
    const WS_CHILD: u32 = 0x40000000;
    const WS_TABSTOP: u32 = 0x00010000;
    const WS_BORDER: u32 = 0x00800000;
    const ES_AUTOHSCROLL: u32 = 0x0080;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const BS_AUTOCHECKBOX: u32 = 0x0003;
    const BM_GETCHECK: u32 = 0x00F0;
    const BM_SETCHECK: u32 = 0x00F1;
    const BST_CHECKED: usize = 1;
    const WM_COMMAND: u32 = 0x0111;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    const WM_SETFONT: u32 = 0x0030;
    const DEFAULT_GUI_FONT: i32 = 17;
    const CW_USEDEFAULT: i32 = -2147483648;
    const COLOR_WINDOW: usize = 5;

    const ID_ADDR: isize = 101;
    const ID_CODE: isize = 102;
    const ID_NAME: isize = 103;
    const ID_AUTO: isize = 105;
    const ID_OK: isize = 1;
    const ID_CANCEL: isize = 2;

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfnWndProc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
        cbClsExtra: i32,
        cbWndExtra: i32,
        hInstance: isize,
        hIcon: isize,
        hCursor: isize,
        hbrBackground: isize,
        lpszMenuName: *const u16,
        lpszClassName: *const u16,
    }

    #[repr(C)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MSG {
        hwnd: isize,
        message: u32,
        wParam: usize,
        lParam: isize,
        time: u32,
        pt: POINT,
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hWnd: isize,
            lpText: *const u16,
            lpCaption: *const u16,
            uType: u32,
        ) -> i32;
        fn RegisterClassW(lpWndClass: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            dwExStyle: u32,
            lpClassName: *const u16,
            lpWindowName: *const u16,
            dwStyle: u32,
            x: i32,
            y: i32,
            nWidth: i32,
            nHeight: i32,
            hWndParent: isize,
            hMenu: isize,
            hInstance: isize,
            lpParam: *mut std::ffi::c_void,
        ) -> isize;
        fn DefWindowProcW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
        fn DestroyWindow(hWnd: isize) -> i32;
        fn PostQuitMessage(nExitCode: i32);
        fn GetMessageW(lpMsg: *mut MSG, hWnd: isize, min: u32, max: u32) -> i32;
        fn IsDialogMessageW(hDlg: isize, lpMsg: *mut MSG) -> i32;
        fn TranslateMessage(lpMsg: *const MSG) -> i32;
        fn DispatchMessageW(lpMsg: *const MSG) -> isize;
        fn GetDlgItem(hDlg: isize, nIDDlgItem: i32) -> isize;
        fn GetWindowTextW(hWnd: isize, lpString: *mut u16, nMaxCount: i32) -> i32;
        fn SendMessageW(hWnd: isize, msg: u32, wParam: usize, lParam: isize) -> isize;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetStockObject(i: i32) -> isize;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
        fn CreateMutexW(
            lpMutexAttributes: *mut std::ffi::c_void,
            bInitialOwner: i32,
            lpName: *const u16,
        ) -> isize;
        fn GetLastError() -> u32;
        fn CloseHandle(h: isize) -> i32;
    }

    pub fn show_error(title: &str, message: &str) {
        const MB_OK: u32 = 0x0000_0000;
        const MB_ICONERROR: u32 = 0x0000_0010;
        let msg = to_wide(message);
        let cap = to_wide(title);
        unsafe {
            MessageBoxW(0, msg.as_ptr(), cap.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }

    pub fn acquire_silent() -> Result<super::SingleInstanceGuard, ()> {
        const ERROR_ALREADY_EXISTS: u32 = 183;
        let name = to_wide("Local\\RemoteTClientSingleton");
        unsafe {
            let handle = CreateMutexW(ptr::null_mut(), 0, name.as_ptr());
            if handle != 0 && GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return Err(());
            }
            Ok(super::SingleInstanceGuard { _handle: handle })
        }
    }

    pub fn acquire_or_prompt() -> Result<super::SingleInstanceGuard, bool> {
        const ERROR_ALREADY_EXISTS: u32 = 183;
        const MB_YESNO: u32 = 0x0000_0004;
        const MB_ICONINFORMATION: u32 = 0x0000_0040;
        const IDYES: i32 = 6;

        let name = to_wide("Local\\RemoteTClientSingleton");
        unsafe {
            let handle = CreateMutexW(ptr::null_mut(), 0, name.as_ptr());
            if handle != 0 && GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                let msg = to_wide(
                    "RemoteT 클라이언트가 이미 백그라운드에서 실행 중입니다.\n\n페어링 설정 창을 다시 열까요?",
                );
                let cap = to_wide("RemoteT 클라이언트");
                let ans = MessageBoxW(0, msg.as_ptr(), cap.as_ptr(), MB_YESNO | MB_ICONINFORMATION);
                return Err(ans == IDYES);
            }
            Ok(super::SingleInstanceGuard { _handle: handle })
        }
    }

    thread_local! {
        static DIALOG_RESULT: RefCell<Option<PairingDialogResult>> = const { RefCell::new(None) };
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_edit(hwnd: isize, id: isize) -> String {
        unsafe {
            let h = GetDlgItem(hwnd, id as i32);
            let mut buf = [0u16; 256];
            let len = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            String::from_utf16_lossy(&buf[..len]).trim().to_string()
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as isize;
                if id == ID_OK {
                    let addr = read_edit(hwnd, ID_ADDR);
                    let code = read_edit(hwnd, ID_CODE);
                    let name = read_edit(hwnd, ID_NAME);
                    let hauto = GetDlgItem(hwnd, ID_AUTO as i32);
                    let checked = SendMessageW(hauto, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;
                    if !addr.is_empty() && !code.is_empty() {
                        DIALOG_RESULT.with(|slot| {
                            *slot.borrow_mut() = Some(PairingDialogResult {
                                manager_addr: addr,
                                pairing_code: code,
                                display_name: name,
                                group_name: "기본".into(),
                                enable_autostart: checked,
                            });
                        });
                        DestroyWindow(hwnd);
                    }
                    return 0;
                } else if id == ID_CANCEL {
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                return 0;
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_ctrl(
        parent: isize,
        hinst: isize,
        font: isize,
        class: &str,
        text: &str,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        id: isize,
    ) -> isize {
        unsafe {
            let cls = to_wide(class);
            let txt = to_wide(text);
            let ctrl = CreateWindowExW(
                0,
                cls.as_ptr(),
                txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                w,
                h,
                parent,
                id,
                hinst,
                ptr::null_mut(),
            );
            SendMessageW(ctrl, WM_SETFONT, font as usize, 1);
            ctrl
        }
    }

    pub fn run_dialog(
        default_addr: &str,
        default_name: &str,
        _default_group: &str,
    ) -> Option<PairingDialogResult> {
        DIALOG_RESULT.with(|s| *s.borrow_mut() = None);
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let cls_name = to_wide("RemoteTPairingDlgClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: wnd_proc,
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: 0,
                hCursor: 0,
                hbrBackground: (COLOR_WINDOW + 1) as isize,
                lpszMenuName: ptr::null(),
                lpszClassName: cls_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let title = to_wide("RemoteT 클라이언트 최초 페어링");
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                390,
                232,
                0,
                0,
                hinst,
                ptr::null_mut(),
            );
            if hwnd == 0 {
                return None;
            }
            let font = GetStockObject(DEFAULT_GUI_FONT);

            add_ctrl(hwnd, hinst, font, "STATIC", "매니저 주소 (IP:포트):", 0, 16, 18, 130, 20, 0);
            add_ctrl(hwnd, hinst, font, "EDIT", default_addr, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 152, 16, 205, 22, ID_ADDR);

            add_ctrl(hwnd, hinst, font, "STATIC", "6자리 페어링 코드:", 0, 16, 52, 130, 20, 0);
            add_ctrl(hwnd, hinst, font, "EDIT", "", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 152, 50, 205, 22, ID_CODE);

            add_ctrl(hwnd, hinst, font, "STATIC", "PC 표시 이름:", 0, 16, 86, 130, 20, 0);
            add_ctrl(hwnd, hinst, font, "EDIT", default_name, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 152, 84, 205, 22, ID_NAME);

            let chk = add_ctrl(
                hwnd,
                hinst,
                font,
                "BUTTON",
                "Windows 시작 시 자동 실행 등록",
                WS_TABSTOP | BS_AUTOCHECKBOX,
                16,
                120,
                320,
                22,
                ID_AUTO,
            );
            SendMessageW(chk, BM_SETCHECK, BST_CHECKED, 0);

            add_ctrl(hwnd, hinst, font, "BUTTON", "페어링 연결", WS_TABSTOP | BS_DEFPUSHBUTTON, 162, 154, 95, 28, ID_OK);
            add_ctrl(hwnd, hinst, font, "BUTTON", "취소", WS_TABSTOP, 265, 154, 92, 28, ID_CANCEL);

            let mut msg = MSG {
                hwnd: 0,
                message: 0,
                wParam: 0,
                lParam: 0,
                time: 0,
                pt: POINT { x: 0, y: 0 },
            };
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                if IsDialogMessageW(hwnd, &mut msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        DIALOG_RESULT.with(|s| s.borrow_mut().take())
    }
}
