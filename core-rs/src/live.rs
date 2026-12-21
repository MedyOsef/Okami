//! Capture live via Npcap (Windows) ou libpcap (Unix), chargés à l'exécution.
//!
//! Aucun crate externe et aucune dépendance à l'édition de liens : la
//! bibliothèque système est ouverte avec `LoadLibraryW` / `dlopen`, puis les
//! symboles nécessaires sont résolus avec `GetProcAddress` / `dlsym`. Sans
//! elle, l'erreur est explicite au lieu d'empêcher la compilation.
//!
//! Le module est compilé derrière la feature `live` :
//!
//! ```text
//! cargo build --release --features live
//! okami-core --list-ifaces
//! okami-core --iface "Ethernet" --bpf "tcp port 80"
//! ```

use std::ffi::{CStr, CString};
use std::fmt;
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::packet::LinkType;
use crate::pcapfile::RawRecord;

/// Taille maximale d'un paquet remis par le pilote (garde-fou).
const MAX_PACKET: usize = 16 * 1024 * 1024;

/// Demande d'arrêt (Ctrl+C, SIGINT/SIGTERM) lue par la boucle de capture.
static STOP: AtomicBool = AtomicBool::new(false);

/// Vrai si l'utilisateur a demandé l'arrêt de la capture.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Demande l'arrêt (utilisé par le gestionnaire de signaux et les tests).
pub fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
}

/// Remet le drapeau d'arrêt à zéro (avant un nouveau démarrage).
pub fn reset_stop() {
    STOP.store(false, Ordering::Relaxed);
}

/// Installe le gestionnaire de Ctrl+C (Windows) ou SIGINT/SIGTERM (Unix).
pub fn install_stop_handler() {
    signal::install();
}

#[cfg(windows)]
mod signal {
    use super::STOP;
    use std::sync::atomic::Ordering;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn on_ctrl(_event: u32) -> i32 {
        STOP.store(true, Ordering::Relaxed);
        1
    }

    pub fn install() {
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
}

#[cfg(unix)]
mod signal {
    use super::STOP;
    use std::os::raw::c_int;
    use std::sync::atomic::Ordering;

    extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
    }

    extern "C" fn on_signal(_sig: c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    pub fn install() {
        let handler = on_signal as extern "C" fn(c_int) as usize;
        unsafe {
            signal(2, handler); // SIGINT
            signal(15, handler); // SIGTERM
        }
    }
}

// ---------------------------------------------------------------------------
// Chargement dynamique de la bibliothèque
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::os::raw::{c_char, c_int};

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *const c_void;
        fn FreeLibrary(module: *mut c_void) -> c_int;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }

    /// LOAD_WITH_ALTERED_SEARCH_PATH : cherche aussi les dépendances
    /// (Packet.dll) à côté de wpcap.dll, dans System32\Npcap.
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    pub unsafe fn open() -> Result<*mut c_void, &'static str> {
        // Npcap en mode natif (sans compatibilité WinPcap) installe ses DLL
        // dans System32\Npcap. Le wpcap.dll de System32 peut alors être un
        // vieux WinPcap qui ne voit pas le pilote Npcap actif : on essaie
        // donc la DLL de Npcap d'abord, puis le nom nu (mode compatible).
        if let Some(module) = load_npcap() {
            return Ok(module);
        }
        let wide: Vec<u16> = "wpcap.dll\0".encode_utf16().collect();
        let module = LoadLibraryW(wide.as_ptr());
        if module.is_null() {
            Err("wpcap.dll introuvable (installez Npcap : https://nmap.org/npcap/)")
        } else {
            Ok(module)
        }
    }

    unsafe fn load_npcap() -> Option<*mut c_void> {
        let mut buffer = [0u16; 260];
        let len = GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) as usize;
        if len == 0 || len >= buffer.len() {
            return None;
        }
        let mut path: Vec<u16> = buffer[..len].to_vec();
        path.extend("\\Npcap\\wpcap.dll\0".encode_utf16());
        let module = LoadLibraryExW(
            path.as_ptr(),
            std::ptr::null_mut(),
            LOAD_WITH_ALTERED_SEARCH_PATH,
        );
        if module.is_null() {
            None
        } else {
            Some(module)
        }
    }

    pub unsafe fn symbol(module: *mut c_void, name: *const c_char) -> *mut c_void {
        GetProcAddress(module, name) as *mut c_void
    }

    pub unsafe fn close(module: *mut c_void) {
        FreeLibrary(module);
    }
}

#[cfg(unix)]
mod platform {
    use std::ffi::c_void;
    use std::os::raw::{c_char, c_int};

    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    const RTLD_NOW: c_int = 2;

    pub unsafe fn open() -> Result<*mut c_void, &'static str> {
        for name in ["libpcap.so.1\0", "libpcap.so\0", "libpcap.dylib\0"] {
            let module = dlopen(name.as_ptr() as *const c_char, RTLD_NOW);
            if !module.is_null() {
                return Ok(module);
            }
        }
        Err("libpcap introuvable (installez libpcap)")
    }

    pub unsafe fn symbol(module: *mut c_void, name: *const c_char) -> *mut c_void {
        dlsym(module, name)
    }

    pub unsafe fn close(module: *mut c_void) {
        dlclose(module);
    }
}

// ---------------------------------------------------------------------------
// Types C de libpcap / Npcap
// ---------------------------------------------------------------------------
#[repr(C)]
struct PcapT {
    _private: [u8; 0],
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

/// `struct bpf_program { u_int bf_len; struct bpf_insn *bf_insns; }`.
#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

/// `struct pcap_stat` : les deux premiers champs sont communs à toutes les
/// plateformes ; le reste est de la place de réserve (Linux écrit un 4e
/// champ, Windows n'en écrit que trois).
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
    _reserve: c_uint,
}

/// `struct pcap_pkthdr` : un `timeval` suivi de `caplen` et `len`.
/// Sous Windows, `long` fait 32 bits ; sous Unix 64 bits, il en fait 64.
#[cfg(windows)]
#[repr(C)]
struct PcapPkthdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

#[cfg(all(unix, target_pointer_width = "64"))]
#[repr(C)]
struct PcapPkthdr {
    ts_sec: i64,
    ts_usec: i64,
    caplen: u32,
    len: u32,
}

#[cfg(all(unix, target_pointer_width = "32"))]
#[repr(C)]
struct PcapPkthdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

type FindAllDevsFn = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevsFn = unsafe extern "C" fn(*mut PcapIf);
type OpenLiveFn =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type CompileFn =
    unsafe extern "C" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int;
type SetFilterFn = unsafe extern "C" fn(*mut PcapT, *mut BpfProgram) -> c_int;
type FreeCodeFn = unsafe extern "C" fn(*mut BpfProgram);
type DataLinkFn = unsafe extern "C" fn(*mut PcapT) -> c_int;
type DispatchFn = unsafe extern "C" fn(*mut PcapT, c_int, Option<BatchHandler>, *mut u8) -> c_int;
type StatsFn = unsafe extern "C" fn(*mut PcapT, *mut PcapStat) -> c_int;
type GetErrFn = unsafe extern "C" fn(*mut PcapT) -> *const c_char;
type CloseFn = unsafe extern "C" fn(*mut PcapT);

type BatchHandler = unsafe extern "C" fn(*mut u8, *const PcapPkthdr, *const u8);

/// Erreur de capture live, avec un message exploitable par la CLI.
#[derive(Debug)]
pub enum LiveError {
    /// Bibliothèque système absente ou symbole manquant.
    Unavailable(String),
    /// Ouverture de l'interface refusée (droits, nom inconnu…).
    Interface(String),
    /// Filtre BPF refusé par la bibliothèque.
    Filter(String),
    /// Erreur pendant la lecture.
    Read(String),
    /// Argument invalide (nom contenant un octet nul).
    InvalidArgument(String),
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg)
            | Self::Interface(msg)
            | Self::Filter(msg)
            | Self::Read(msg)
            | Self::InvalidArgument(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for LiveError {}

/// Une interface capturable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    /// Nom à passer à `--iface` (ex. `\Device\NPF_{…}` sous Windows).
    pub name: String,
    /// Description lisible fournie par Npcap/libpcap (peut être vide).
    pub description: String,
}

/// Compteurs du pilote : paquets vus, remis au moteur, perdus.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveCounters {
    pub received: u64,
    pub dropped: u64,
    pub if_dropped: u64,
}

/// Table des symboles résolus dans la bibliothèque système.
struct Api {
    findalldevs: FindAllDevsFn,
    freealldevs: FreeAllDevsFn,
    open_live: OpenLiveFn,
    compile: CompileFn,
    setfilter: SetFilterFn,
    freecode: FreeCodeFn,
    datalink: DataLinkFn,
    dispatch: DispatchFn,
    stats: StatsFn,
    geterr: GetErrFn,
    close: CloseFn,
    module: *mut c_void,
}

impl Api {
    fn load() -> Result<Self, LiveError> {
        let module =
            unsafe { platform::open() }.map_err(|msg| LiveError::Unavailable(msg.to_string()))?;

        macro_rules! resolve {
            ($name:literal, $ty:ty) => {{
                const BYTES: &[u8] = concat!($name, "\0").as_bytes();
                let ptr = unsafe { platform::symbol(module, BYTES.as_ptr() as *const c_char) };
                if ptr.is_null() {
                    unsafe { platform::close(module) };
                    return Err(LiveError::Unavailable(format!(
                        "symbole {} absent de la bibliothèque de capture",
                        $name
                    )));
                }
                unsafe { std::mem::transmute_copy::<*mut c_void, $ty>(&ptr) }
            }};
        }

        Ok(Self {
            findalldevs: resolve!("pcap_findalldevs", FindAllDevsFn),
            freealldevs: resolve!("pcap_freealldevs", FreeAllDevsFn),
            open_live: resolve!("pcap_open_live", OpenLiveFn),
            compile: resolve!("pcap_compile", CompileFn),
            setfilter: resolve!("pcap_setfilter", SetFilterFn),
            freecode: resolve!("pcap_freecode", FreeCodeFn),
            datalink: resolve!("pcap_datalink", DataLinkFn),
            dispatch: resolve!("pcap_dispatch", DispatchFn),
            stats: resolve!("pcap_stats", StatsFn),
            geterr: resolve!("pcap_geterr", GetErrFn),
            close: resolve!("pcap_close", CloseFn),
            module,
        })
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        unsafe { platform::close(self.module) };
    }
}

unsafe fn c_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}

/// Énumère les interfaces capturables par Npcap/libpcap.
pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, LiveError> {
    let api = Api::load()?;
    let mut head: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0 as c_char; 256];
    let rc = unsafe { (api.findalldevs)(&mut head, errbuf.as_mut_ptr()) };
    if rc != 0 {
        let msg = unsafe { c_string(errbuf.as_ptr()) };
        return Err(LiveError::Interface(format!(
            "énumération impossible : {}",
            if msg.is_empty() {
                "erreur inconnue"
            } else {
                &msg
            }
        )));
    }

    let mut result = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let iface = unsafe { &*current };
        result.push(InterfaceInfo {
            name: unsafe { c_string(iface.name) },
            description: unsafe { c_string(iface.description) },
        });
        current = iface.next;
    }
    unsafe { (api.freealldevs)(head) };
    Ok(result)
}

/// Contexte passé au callback C de `pcap_dispatch`.
struct BatchCtx<'a> {
    out: &'a mut Vec<RawRecord>,
    linktype: LinkType,
}

unsafe extern "C" fn on_batch(user: *mut u8, header: *const PcapPkthdr, data: *const u8) {
    if user.is_null() || header.is_null() {
        return;
    }
    let ctx = &mut *(user as *mut BatchCtx);
    let hdr = &*header;
    let caplen = hdr.caplen as usize;
    if caplen > MAX_PACKET {
        return;
    }
    let slice: &[u8] = if caplen == 0 {
        &[]
    } else if data.is_null() {
        return;
    } else {
        std::slice::from_raw_parts(data, caplen)
    };
    let ts = hdr.ts_sec.max(0) as f64 + (hdr.ts_usec.max(0) as f64) / 1_000_000.0;
    ctx.out.push(RawRecord {
        ts,
        data: slice.to_vec(),
        wirelen: hdr.len as usize,
        linktype: ctx.linktype,
    });
}

/// Capture live ouverte sur une interface.
pub struct LiveCapture {
    api: Api,
    handle: *mut PcapT,
    linktype: LinkType,
}

/// Paramètres d'ouverture.
#[derive(Debug, Clone)]
pub struct LiveOptions {
    /// Taille maximale capturée par paquet (65535 couvre Ethernet standard).
    pub snaplen: u32,
    /// Mode promiscuous.
    pub promiscuous: bool,
    /// Délai max d'attente d'un lot avant de rendre la main (ms).
    pub timeout_ms: u32,
    /// Taille max d'un lot renvoyé par `read_batch`.
    pub batch_size: usize,
}

impl Default for LiveOptions {
    fn default() -> Self {
        Self {
            snaplen: 65_535,
            promiscuous: false,
            timeout_ms: 200,
            batch_size: 64,
        }
    }
}

impl LiveCapture {
    /// Ouvre une interface, applique éventuellement un filtre BPF.
    pub fn open(iface: &str, bpf: &str, options: &LiveOptions) -> Result<Self, LiveError> {
        let api = Api::load()?;
        let device = CString::new(iface)
            .map_err(|_| LiveError::InvalidArgument("nom d'interface invalide".into()))?;
        let mut errbuf = [0 as c_char; 256];
        let handle = unsafe {
            (api.open_live)(
                device.as_ptr(),
                options.snaplen.min(i32::MAX as u32) as c_int,
                c_int::from(options.promiscuous),
                options.timeout_ms.min(i32::MAX as u32) as c_int,
                errbuf.as_mut_ptr(),
            )
        };
        if handle.is_null() {
            let msg = unsafe { c_string(errbuf.as_ptr()) };
            return Err(LiveError::Interface(format!(
                "ouverture impossible : {}",
                if msg.is_empty() {
                    "erreur inconnue"
                } else {
                    &msg
                }
            )));
        }

        if !bpf.trim().is_empty() {
            if let Err(err) = apply_filter(&api, handle, bpf) {
                unsafe { (api.close)(handle) };
                return Err(err);
            }
        }

        let dlt = unsafe { (api.datalink)(handle) };
        if dlt < 0 {
            let msg = unsafe { c_string((api.geterr)(handle)) };
            unsafe { (api.close)(handle) };
            return Err(LiveError::Interface(format!(
                "type de lien illisible : {}",
                if msg.is_empty() {
                    "erreur inconnue"
                } else {
                    &msg
                }
            )));
        }
        let linktype = LinkType::from_u32(dlt as u32);
        Ok(Self {
            api,
            handle,
            linktype,
        })
    }

    pub fn linktype(&self) -> LinkType {
        self.linktype
    }

    /// Lit jusqu'à `max` paquets sans bloquer plus que `timeout_ms`.
    ///
    /// Retourne le nombre de paquets ajoutés à `out` — 0 si le délai
    /// d'attente a expiré sans trafic (la boucle peut alors vérifier
    /// l'arrêt demandé).
    pub fn read_batch(&mut self, max: usize, out: &mut Vec<RawRecord>) -> Result<usize, LiveError> {
        let before = out.len();
        let mut ctx = BatchCtx {
            out,
            linktype: self.linktype,
        };
        let user = (&mut ctx as *mut BatchCtx).cast::<u8>();
        let rc = unsafe {
            (self.api.dispatch)(
                self.handle,
                max.clamp(1, i32::MAX as usize) as c_int,
                Some(on_batch),
                user,
            )
        };
        let added = ctx.out.len() - before;
        if rc < 0 && rc != -2 {
            let msg = unsafe { c_string((self.api.geterr)(self.handle)) };
            return Err(LiveError::Read(if msg.is_empty() {
                format!("erreur de lecture ({rc})")
            } else {
                msg
            }));
        }
        Ok(added)
    }

    /// Compteurs du pilote (`pcap_stats`), `None` s'ils sont indisponibles.
    pub fn counters(&self) -> Option<LiveCounters> {
        let mut stats = PcapStat::default();
        let rc = unsafe { (self.api.stats)(self.handle, &mut stats) };
        if rc == 0 {
            Some(LiveCounters {
                received: u64::from(stats.ps_recv),
                dropped: u64::from(stats.ps_drop),
                if_dropped: u64::from(stats.ps_ifdrop),
            })
        } else {
            None
        }
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        unsafe { (self.api.close)(self.handle) };
    }
}

fn apply_filter(api: &Api, handle: *mut PcapT, bpf: &str) -> Result<(), LiveError> {
    let expr =
        CString::new(bpf).map_err(|_| LiveError::InvalidArgument("filtre BPF invalide".into()))?;
    let mut program = BpfProgram {
        bf_len: 0,
        bf_insns: ptr::null_mut(),
    };
    let rc = unsafe { (api.compile)(handle, &mut program, expr.as_ptr(), 1, 0xFFFF_FFFF) };
    if rc != 0 {
        let msg = unsafe { c_string((api.geterr)(handle)) };
        return Err(LiveError::Filter(format!(
            "filtre BPF refusé : {}",
            if msg.is_empty() { bpf } else { &msg }
        )));
    }
    let rc = unsafe { (api.setfilter)(handle, &mut program) };
    unsafe { (api.freecode)(&mut program) };
    if rc != 0 {
        let msg = unsafe { c_string((api.geterr)(handle)) };
        return Err(LiveError::Filter(format!(
            "application du filtre impossible : {}",
            if msg.is_empty() { bpf } else { &msg }
        )));
    }
    Ok(())
}
