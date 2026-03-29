use std::fs;
use windows::Win32::Foundation::*;
use windows::Win32::System::Diagnostics::Debug::Extensions::*;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION64, PAGE_EXECUTE_READWRITE,
};
use windows::core::*;
use yara_x::{Compiler, Scanner};

macro_rules! display_windbg_console_message {
    ($com_object_msg:expr, $msg:expr) => {
        unsafe {
            let _ = $com_object_msg
                .OutputWide(DEBUG_OUTPUT_NORMAL, &windows::core::HSTRING::from(&$msg));
        };
    };
}

struct MemoryIterator {
    com_object: IDebugDataSpaces4,
    current_offset: u64,
    max_offset: u64,
    com_object_msg: IDebugControl4,
}

impl MemoryIterator {
    pub fn new(client: &IDebugClient) -> Result<Self> {
        let com_object: IDebugDataSpaces4 = client.cast()?; //? return error else give me value.
        let com_object_msg: IDebugControl4 = client.cast()?;

        Ok({
            Self {
                com_object,
                current_offset: 0,
                max_offset: 0x7FFFFFFFFFFF,
                com_object_msg,
            }
        })
    }

    pub fn next_rwx_memory(&mut self) -> Result<Option<(u64, Vec<u8>)>> {
        while self.current_offset < self.max_offset {
            let msg: String = format!("Checking memory address {:x}.\n", self.current_offset);
            display_windbg_console_message!(self.com_object_msg, msg);

            let mut info = MEMORY_BASIC_INFORMATION64::default();

            unsafe {
                self.com_object
                    .QueryVirtual(self.current_offset, &mut info)?;
            }

            let region_size = info.RegionSize;

            let is_committed = (info.State.0 & MEM_COMMIT.0) != 0;
            let is_rwx = (info.Protect.0 & PAGE_EXECUTE_READWRITE.0) != 0;

            if is_committed & is_rwx {
                let mut buffer = vec![0u8; region_size as usize];
                let mut bytes_read = 0u32;

                unsafe {
                    let status = self.com_object.ReadVirtual(
                        self.current_offset,
                        buffer.as_mut_ptr() as *mut std::ffi::c_void,
                        buffer.len() as u32,
                        Some(&mut bytes_read as *mut u32),
                    );

                    if status.is_ok() {
                        buffer.truncate(bytes_read as usize);

                        let yara_start_address = self.current_offset;
                        self.current_offset += region_size;

                        return Ok(Some((yara_start_address, buffer)));
                    }
                }
            }

            self.current_offset += region_size;

            if region_size == 0 {
                break;
            }
        }
        Ok(None)
    }
}

///# Safety
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DebugExtensionInitialize(
    version: *mut u32,
    flags: *mut u32,
) -> HRESULT {
    unsafe {
        if !version.is_null() {
            *version = 1;
        }

        if !flags.is_null() {
            *flags = 0;
        }
    }

    S_OK
}

///# Safety
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DebugExtensionUnInitialize() {}

///# Safety
#[unsafe(no_mangle)]
pub unsafe extern "system" fn purplescan(client: *mut std::ffi::c_void, args: PCSTR) -> HRESULT {
    let r_client: IDebugClient = unsafe { std::mem::transmute(client) };

    //cast() = QueryInterface.
    let control: IDebugControl4 = match r_client.cast() {
        Ok(c) => c,
        Err(_) => return E_FAIL,
    };

    let mut memory_iter = match MemoryIterator::new(&r_client) {
        Ok(iter) => iter,
        Err(_) => {
            let msg = String::from("Failed to get IDebugDataSpaces4 interface.\n");
            display_windbg_console_message!(control, msg);

            return E_FAIL;
        }
    };

    let mut yara_file = String::new();

    if !args.is_null() {
        if let Ok(c_yara_file) = unsafe { args.to_string() } {
            yara_file = c_yara_file;
            if yara_file.is_empty() {
                display_windbg_console_message!(
                    control,
                    String::from("Empty arg passed...valid yara file required.\n")
                );
                return E_FAIL;
            }
        }
    } else {
        display_windbg_console_message!(
            control,
            String::from("Please provide full path to a valid yara file.\n")
        );

        return E_FAIL;
    };

    let rule_source = {
        match fs::read_to_string(&yara_file) {
            Ok(content) => content,
            Err(_e) => {
                display_windbg_console_message!(
                    control,
                    String::from("Reading yara file failed.\n")
                );

                return E_FAIL;
            }
        }
    };

    let mut yara_compiler = Compiler::new();

    if yara_compiler.add_source(rule_source.as_str()).is_err() {
        display_windbg_console_message!(
            control,
            String::from("Error adding yara source file for compile.\n")
        );

        return E_FAIL;
    };

    let rules = yara_compiler.build();
    let mut scanner = Scanner::new(&rules);

    display_windbg_console_message!(
        control,
        String::from("Setup complete. Purple hunter scan starting...\n")
    );

    let mut rwx_section_found = 0;
    let mut threats_found = 0;

    while let Ok(Some((address, buffer))) = memory_iter.next_rwx_memory() {
        rwx_section_found += 1;

        let msg = format!(
            "Found rwx region at {:x} (Size: {} bytes)...execute yara scan\n",
            address,
            buffer.len()
        );

        display_windbg_console_message!(control, msg);

        if let Ok(scan_results) = scanner.scan(&buffer) {
            let matches: Vec<_> = scan_results.matching_rules().collect();

            if !matches.is_empty() {
                threats_found += 1;

                let msg = format!("Threat detected at rwx region at {:x}\n", address);
                display_windbg_console_message!(control, msg);

                for matched_rule in matches {
                    let msg = format!("Rules Match {}\n", matched_rule.identifier());
                    display_windbg_console_message!(control, msg);
                }
            }
        }
    }

    let msg = format!(
        "***********************Summary*********************** \n Scan complete. {} rwx memory regions found. {} threats found.\n",
        rwx_section_found, threats_found
    );
    display_windbg_console_message!(control, msg);

    S_OK
}