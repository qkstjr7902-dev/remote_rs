/// Reusable, leak-free screen capturer abstraction.
/// Default implementation uses Win32 GDI StretchBlt + GetDIBits with RAII Drop cleanup.
pub trait ScreenCapturer: Send {
    fn screen_size(&self) -> (u16, u16);
    fn capture_bgra_scaled(
        &mut self,
        dst_w: u16,
        dst_h: u16,
        out_bgra: &mut Vec<u8>,
    ) -> Result<(), String>;
    /// Releases cached GDI bitmap when entering `StreamMode::Paused` to free GDI/RAM immediately.
    fn release_cached_surface(&mut self);
}

#[cfg(windows)]
pub struct Win32ScreenCapturer {
    src_w: i32,
    src_h: i32,
    mem_dc: isize,
    bitmap: isize,
    cached_w: u16,
    cached_h: u16,
}

#[cfg(windows)]
unsafe impl Send for Win32ScreenCapturer {}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win32_gdi {
    pub const SM_CXSCREEN: i32 = 0;
    pub const SM_CYSCREEN: i32 = 1;
    pub const SRCCOPY: u32 = 0x00CC0020;
    pub const HALFTONE: i32 = 4;
    pub const DIB_RGB_COLORS: u32 = 0;
    pub const BI_RGB: u32 = 0;

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct BITMAPINFOHEADER {
        pub biSize: u32,
        pub biWidth: i32,
        pub biHeight: i32,
        pub biPlanes: u16,
        pub biBitCount: u16,
        pub biCompression: u32,
        pub biSizeImage: u32,
        pub biXPelsPerMeter: i32,
        pub biYPelsPerMeter: i32,
        pub biClrUsed: u32,
        pub biClrImportant: u32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct BITMAPINFO {
        pub bmiHeader: BITMAPINFOHEADER,
        pub bmiColors: [u32; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn GetSystemMetrics(nIndex: i32) -> i32;
        pub fn GetDC(hWnd: isize) -> isize;
        pub fn ReleaseDC(hWnd: isize, hDC: isize) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        pub fn CreateCompatibleDC(hdc: isize) -> isize;
        pub fn DeleteDC(hdc: isize) -> i32;
        pub fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
        pub fn SelectObject(hdc: isize, h: isize) -> isize;
        pub fn DeleteObject(ho: isize) -> i32;
        pub fn SetStretchBltMode(hdc: isize, mode: i32) -> i32;
        pub fn StretchBlt(
            hdcDest: isize,
            xDest: i32,
            yDest: i32,
            wDest: i32,
            hDest: i32,
            hdcSrc: isize,
            xSrc: i32,
            ySrc: i32,
            wSrc: i32,
            hSrc: i32,
            rop: u32,
        ) -> i32;
        pub fn GetDIBits(
            hdc: isize,
            hbm: isize,
            start: u32,
            cLines: u32,
            lpvBits: *mut u8,
            lpbmi: *mut BITMAPINFO,
            usage: u32,
        ) -> i32;
    }
}

#[cfg(windows)]
impl Win32ScreenCapturer {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let src_w = win32_gdi::GetSystemMetrics(win32_gdi::SM_CXSCREEN).max(1);
            let src_h = win32_gdi::GetSystemMetrics(win32_gdi::SM_CYSCREEN).max(1);
            let screen_dc = win32_gdi::GetDC(0);
            if screen_dc == 0 {
                return Err("GetDC(0) failed".into());
            }
            let mem_dc = win32_gdi::CreateCompatibleDC(screen_dc);
            win32_gdi::ReleaseDC(0, screen_dc);
            if mem_dc == 0 {
                return Err("CreateCompatibleDC failed".into());
            }
            win32_gdi::SetStretchBltMode(mem_dc, win32_gdi::HALFTONE);
            Ok(Self {
                src_w,
                src_h,
                mem_dc,
                bitmap: 0,
                cached_w: 0,
                cached_h: 0,
            })
        }
    }

    fn ensure_bitmap(&mut self, screen_dc: isize, w: u16, h: u16) -> Result<(), String> {
        if self.bitmap != 0 && self.cached_w == w && self.cached_h == h {
            return Ok(());
        }
        unsafe {
            if self.bitmap != 0 {
                win32_gdi::DeleteObject(self.bitmap);
                self.bitmap = 0;
            }
            let bmp = win32_gdi::CreateCompatibleBitmap(screen_dc, w as i32, h as i32);
            if bmp == 0 {
                return Err("CreateCompatibleBitmap failed".into());
            }
            self.bitmap = bmp;
            self.cached_w = w;
            self.cached_h = h;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for Win32ScreenCapturer {
    fn drop(&mut self) {
        unsafe {
            if self.bitmap != 0 {
                win32_gdi::DeleteObject(self.bitmap);
                self.bitmap = 0;
            }
            if self.mem_dc != 0 {
                win32_gdi::DeleteDC(self.mem_dc);
                self.mem_dc = 0;
            }
        }
    }
}

#[cfg(windows)]
impl ScreenCapturer for Win32ScreenCapturer {
    fn screen_size(&self) -> (u16, u16) {
        (self.src_w as u16, self.src_h as u16)
    }

    fn capture_bgra_scaled(
        &mut self,
        dst_w: u16,
        dst_h: u16,
        out_bgra: &mut Vec<u8>,
    ) -> Result<(), String> {
        let w = dst_w.max(1);
        let h = dst_h.max(1);
        let byte_len = (w as usize) * (h as usize) * 4;
        out_bgra.resize(byte_len, 255);

        unsafe {
            self.src_w = win32_gdi::GetSystemMetrics(win32_gdi::SM_CXSCREEN).max(1);
            self.src_h = win32_gdi::GetSystemMetrics(win32_gdi::SM_CYSCREEN).max(1);

            let screen_dc = win32_gdi::GetDC(0);
            if screen_dc == 0 {
                return Err("GetDC(0) failed".into());
            }
            if let Err(e) = self.ensure_bitmap(screen_dc, w, h) {
                win32_gdi::ReleaseDC(0, screen_dc);
                return Err(e);
            }

            let old = win32_gdi::SelectObject(self.mem_dc, self.bitmap);
            let ok = win32_gdi::StretchBlt(
                self.mem_dc,
                0,
                0,
                w as i32,
                h as i32,
                screen_dc,
                0,
                0,
                self.src_w,
                self.src_h,
                win32_gdi::SRCCOPY,
            );
            win32_gdi::ReleaseDC(0, screen_dc);

            if ok == 0 {
                win32_gdi::SelectObject(self.mem_dc, old);
                return Err("StretchBlt failed".into());
            }

            let mut bmi = win32_gdi::BITMAPINFO {
                bmiHeader: win32_gdi::BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<win32_gdi::BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32), // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: win32_gdi::BI_RGB,
                    biSizeImage: byte_len as u32,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [0],
            };

            let lines = win32_gdi::GetDIBits(
                self.mem_dc,
                self.bitmap,
                0,
                h as u32,
                out_bgra.as_mut_ptr(),
                &mut bmi,
                win32_gdi::DIB_RGB_COLORS,
            );
            win32_gdi::SelectObject(self.mem_dc, old);

            if lines == 0 {
                return Err("GetDIBits failed".into());
            }
        }
        // Keep native BGRA layout: jpeg-encoder encodes ColorType::Bgra directly (zero pixel-swap CPU).
        Ok(())
    }

    fn release_cached_surface(&mut self) {
        unsafe {
            if self.bitmap != 0 {
                win32_gdi::DeleteObject(self.bitmap);
                self.bitmap = 0;
                self.cached_w = 0;
                self.cached_h = 0;
            }
        }
    }
}
