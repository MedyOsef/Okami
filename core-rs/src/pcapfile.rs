//! Lecture des captures **`.pcap`** classiques et **`.pcapng`**.
//!
//! Streaming (pas de fichier entier en mémoire), zéro dépendance. Les deux
//! formats que produit Ōkami (export pcapng par défaut, pcap classique en
//! option) sont lus, y compris les captures en résolution nanoseconde et les
//! sections pcapng à résolution personnalisée (`if_tsresol`).

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read};
use std::path::Path;

use crate::packet::LinkType;

/// Taille maximale d'un paquet, garde-fou contre un fichier corrompu.
const MAX_PACKET: usize = 16 * 1024 * 1024;
/// Taille maximale d'un bloc pcapng.
const MAX_BLOCK: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub enum PcapError {
    Io(io::Error),
    Malformed(&'static str),
    Unsupported(String),
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "erreur de lecture : {err}"),
            Self::Malformed(reason) => write!(f, "capture invalide : {reason}"),
            Self::Unsupported(what) => write!(f, "capture non prise en charge : {what}"),
        }
    }
}

impl std::error::Error for PcapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PcapError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Un paquet brut lu d'une capture, avec son horodatage et son type de lien.
#[derive(Debug, Clone)]
pub struct RawRecord {
    pub ts: f64,
    pub data: Vec<u8>,
    pub wirelen: usize,
    pub linktype: LinkType,
}

#[derive(Debug, Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        let pair = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(pair),
            Self::Big => u16::from_be_bytes(pair),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(quad),
            Self::Big => u32::from_be_bytes(quad),
        }
    }
}

/// Préfixe déjà lu puis le reste du flux (pour détecter le format sans
/// pouvoir revenir en arrière dans un `Read` non seekable).
struct Prefixed<R> {
    prefix: Cursor<Vec<u8>>,
    inner: R,
}

impl<R: Read> Read for Prefixed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.prefix.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

fn read_exact_count<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fichier vide ou tronqué",
            ));
        }
        filled += n;
    }
    Ok(())
}

/// Lit exactement `buf` ; retourne `false` si EOF avant le premier octet.
fn try_read_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "en-tête tronqué",
            ));
        }
        filled += n;
    }
    Ok(true)
}

/// Lecteur unifié : le format est reconnu à la lecture des 4 premiers octets.
pub enum PcapReader<R: Read> {
    Classic(ClassicReader<R>),
    PcapNg(PcapNgReader<R>),
}

impl PcapReader<File> {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::open(path)?;
        Self::new(file)
    }
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut inner: R) -> Result<Self, PcapError> {
        let mut magic = [0u8; 4];
        read_exact_count(&mut inner, &mut magic)?;
        let prefixed = Prefixed {
            prefix: Cursor::new(magic.to_vec()),
            inner,
        };
        if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
            Ok(Self::PcapNg(PcapNgReader::new(prefixed)?))
        } else {
            Ok(Self::Classic(ClassicReader::new(prefixed)?))
        }
    }
}

impl<R: Read> Iterator for PcapReader<R> {
    type Item = Result<RawRecord, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Classic(reader) => reader.next_record().transpose(),
            Self::PcapNg(reader) => reader.next_record().transpose(),
        }
    }
}

// ---------------------------------------------------------------------------
// PCAP classique
// ---------------------------------------------------------------------------
pub struct ClassicReader<R: Read> {
    reader: BufReader<Prefixed<R>>,
    endian: Endian,
    units_per_sec: f64,
    linktype: LinkType,
}

impl<R: Read> ClassicReader<R> {
    fn new(inner: Prefixed<R>) -> Result<Self, PcapError> {
        let mut reader = BufReader::new(inner);
        let mut magic = [0u8; 4];
        read_exact_count(&mut reader, &mut magic)?;
        let magic_be = u32::from_be_bytes(magic);
        let (endian, units_per_sec) = match magic_be {
            0xa1b2_c3d4 => (Endian::Big, 1_000_000.0),
            0xa1b2_3c4d => (Endian::Big, 1_000_000_000.0),
            0xd4c3_b2a1 => (Endian::Little, 1_000_000.0),
            0x4d3c_b2a1 => (Endian::Little, 1_000_000_000.0),
            _ => return Err(PcapError::Malformed("magic pcap inconnu")),
        };
        let mut header = [0u8; 20];
        read_exact_count(&mut reader, &mut header)?;
        let network = endian.u32(&header[16..20]);
        Ok(Self {
            reader,
            endian,
            units_per_sec,
            linktype: LinkType::from_u32(network),
        })
    }

    fn next_record(&mut self) -> Result<Option<RawRecord>, PcapError> {
        let mut header = [0u8; 16];
        if !try_read_exact(&mut self.reader, &mut header)? {
            return Ok(None);
        }
        let sec = self.endian.u32(&header[0..4]);
        let frac = self.endian.u32(&header[4..8]);
        let caplen = self.endian.u32(&header[8..12]) as usize;
        let wirelen = self.endian.u32(&header[12..16]) as usize;
        if caplen > MAX_PACKET {
            return Err(PcapError::Malformed("longueur de paquet absurde"));
        }
        let mut data = vec![0u8; caplen];
        read_exact_count(&mut self.reader, &mut data)?;
        Ok(Some(RawRecord {
            ts: f64::from(sec) + f64::from(frac) / self.units_per_sec,
            data,
            wirelen,
            linktype: self.linktype,
        }))
    }
}

// ---------------------------------------------------------------------------
// PCAPNG
// ---------------------------------------------------------------------------
const BLOCK_SHB: u32 = 0x0A0D_0D0A;
const BLOCK_IDB: u32 = 0x0000_0001;
const BLOCK_SPB: u32 = 0x0000_0003;
const BLOCK_EPB: u32 = 0x0000_0006;

struct Interface {
    linktype: LinkType,
    units_per_sec: f64,
}

pub struct PcapNgReader<R: Read> {
    reader: BufReader<Prefixed<R>>,
    endian: Option<Endian>,
    interfaces: Vec<Interface>,
    last_ts: f64,
}

impl<R: Read> PcapNgReader<R> {
    fn new(inner: Prefixed<R>) -> Result<Self, PcapError> {
        let mut reader = BufReader::new(inner);
        // Section Header Block : type(4) + longueur(4) + byte-order magic(4).
        let mut head = [0u8; 12];
        read_exact_count(&mut reader, &mut head)?;
        if u32::from_le_bytes([head[0], head[1], head[2], head[3]]) != BLOCK_SHB {
            return Err(PcapError::Malformed("ce n'est pas un pcapng"));
        }
        // Le BOM *stocké* dépend de l'endianness du fichier : les octets
        // `4D 3C 2B 1A` désignent un fichier little-endian (valeur lue en
        // little = 0x1A2B3C4D), et `1A 2B 3C 4D` un fichier big-endian.
        let bom = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
        let endian = match bom {
            0x1A2B_3C4D => Endian::Little,
            0x4D3C_2B1A => Endian::Big,
            _ => return Err(PcapError::Malformed("byte-order magic pcapng invalide")),
        };
        let total = endian.u32(&head[4..8]) as usize;
        if !(28..=MAX_BLOCK).contains(&total) {
            return Err(PcapError::Malformed("taille de SHB invalide"));
        }
        let mut rest = vec![0u8; total - 12];
        read_exact_count(&mut reader, &mut rest)?;
        if endian.u32(&rest[rest.len() - 4..]) as usize != total {
            return Err(PcapError::Malformed("SHB incohérent"));
        }
        Ok(Self {
            reader,
            endian: Some(endian),
            interfaces: Vec::new(),
            last_ts: 0.0,
        })
    }

    fn next_record(&mut self) -> Result<Option<RawRecord>, PcapError> {
        loop {
            let mut head = [0u8; 8];
            if !try_read_exact(&mut self.reader, &mut head)? {
                return Ok(None);
            }
            let endian = self
                .endian
                .ok_or(PcapError::Malformed("bloc avant le Section Header"))?;
            let block_type = endian.u32(&head[0..4]);
            let total = endian.u32(&head[4..8]) as usize;
            if !(12..=MAX_BLOCK).contains(&total) {
                return Err(PcapError::Malformed("taille de bloc invalide"));
            }
            let mut body = vec![0u8; total - 8];
            read_exact_count(&mut self.reader, &mut body)?;
            if endian.u32(&body[body.len() - 4..]) as usize != total {
                return Err(PcapError::Malformed("longueur de bloc incohérente"));
            }
            let content = &body[..body.len() - 4];

            match block_type {
                BLOCK_SHB => {
                    // Nouvelle section : on ne gère que l'endianness identique.
                    if content.len() < 4 {
                        return Err(PcapError::Malformed("SHB tronqué"));
                    }
                    let bom = u32::from_le_bytes([content[0], content[1], content[2], content[3]]);
                    let new_endian = match bom {
                        0x1A2B_3C4D => Endian::Little,
                        0x4D3C_2B1A => Endian::Big,
                        _ => return Err(PcapError::Malformed("byte-order magic invalide")),
                    };
                    if matches!((new_endian, endian), (Endian::Big, Endian::Little))
                        || matches!((new_endian, endian), (Endian::Little, Endian::Big))
                    {
                        return Err(PcapError::Unsupported(
                            "pcapng multi-sections à endianness mixte".to_string(),
                        ));
                    }
                }
                BLOCK_IDB => self.parse_interface(endian, content)?,
                BLOCK_EPB => return self.parse_enhanced(endian, content).map(Some),
                BLOCK_SPB => return self.parse_simple(endian, content).map(Some),
                _ => {}
            }
        }
    }

    fn parse_interface(&mut self, endian: Endian, content: &[u8]) -> Result<(), PcapError> {
        if content.len() < 8 {
            return Err(PcapError::Malformed("IDB tronqué"));
        }
        let linktype = LinkType::from_u32(u32::from(endian.u16(&content[0..2])));
        let mut units_per_sec = 1_000_000.0; // défaut pcapng : microsecondes
        let mut offset = 8;
        while offset + 4 <= content.len() {
            let code = endian.u16(&content[offset..offset + 2]);
            let len = usize::from(endian.u16(&content[offset + 2..offset + 4]));
            offset += 4;
            if code == 0 {
                break;
            }
            if offset + len > content.len() {
                break;
            }
            if code == 9 && len >= 1 {
                let value = content[offset];
                units_per_sec = if value & 0x80 != 0 {
                    2f64.powi(-i32::from(value & 0x7F))
                } else {
                    10f64.powi(i32::from(value))
                };
            }
            offset += (len + 3) & !3;
        }
        self.interfaces.push(Interface {
            linktype,
            units_per_sec,
        });
        Ok(())
    }

    fn parse_enhanced(&mut self, endian: Endian, content: &[u8]) -> Result<RawRecord, PcapError> {
        if content.len() < 20 {
            return Err(PcapError::Malformed("EPB tronqué"));
        }
        let interface_id = endian.u32(&content[0..4]) as usize;
        let ts_high = u64::from(endian.u32(&content[4..8]));
        let ts_low = u64::from(endian.u32(&content[8..12]));
        let caplen = endian.u32(&content[12..16]) as usize;
        let wirelen = endian.u32(&content[16..20]) as usize;
        if caplen > MAX_PACKET || 20 + caplen > content.len() {
            return Err(PcapError::Malformed("EPB : longueur incohérente"));
        }
        let (linktype, units_per_sec) = {
            let iface = self
                .interfaces
                .get(interface_id)
                .ok_or(PcapError::Malformed("EPB : interface inconnue"))?;
            (iface.linktype, iface.units_per_sec)
        };
        let ticks = (ts_high << 32) | ts_low;
        let ts = ticks as f64 / units_per_sec;
        self.last_ts = ts;
        Ok(RawRecord {
            ts,
            data: content[20..20 + caplen].to_vec(),
            wirelen,
            linktype,
        })
    }

    fn parse_simple(&mut self, endian: Endian, content: &[u8]) -> Result<RawRecord, PcapError> {
        if content.len() < 4 {
            return Err(PcapError::Malformed("SPB tronqué"));
        }
        let wirelen = endian.u32(&content[0..4]) as usize;
        let caplen = wirelen.min(content.len() - 4);
        let linktype = self
            .interfaces
            .first()
            .ok_or(PcapError::Malformed("SPB sans interface"))?
            .linktype;
        Ok(RawRecord {
            ts: self.last_ts, // SPB n'a pas d'horodatage
            data: content[4..4 + caplen].to_vec(),
            wirelen,
            linktype,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lire_un_pcap_classique() {
        let packet = crate::testutil::eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02, &[]);
        let mut file = Vec::new();
        file.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        file.extend_from_slice(&2u16.to_le_bytes());
        file.extend_from_slice(&4u16.to_le_bytes());
        file.extend_from_slice(&0i32.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&65_535u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        file.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        file.extend_from_slice(&500_000u32.to_le_bytes());
        file.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        file.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        file.extend_from_slice(&packet);

        let mut reader = PcapReader::new(Cursor::new(file)).unwrap();
        let record = reader.next().unwrap().unwrap();
        assert_eq!(record.linktype, LinkType::Ethernet);
        assert!((record.ts - 1_700_000_000.5).abs() < 1e-6);
        assert_eq!(record.data.len(), packet.len());
        assert!(reader.next().is_none());
    }

    #[test]
    fn lire_un_pcapng() {
        let packet = crate::testutil::eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02, &[]);
        let file = pcapng_fixture(&packet, 1_700_000_000, 250_000);
        let mut reader = PcapReader::new(Cursor::new(file)).unwrap();
        let record = reader.next().unwrap().unwrap();
        assert_eq!(record.linktype, LinkType::Ethernet);
        assert!((record.ts - 1_700_000_000.25).abs() < 1e-6);
        assert_eq!(record.data, packet);
    }

    pub(crate) fn pcapng_fixture(packet: &[u8], sec: u32, usec: u32) -> Vec<u8> {
        let mut out = Vec::new();
        // SHB (28 octets)
        out.extend_from_slice(&BLOCK_SHB.to_le_bytes());
        out.extend_from_slice(&28u32.to_le_bytes());
        out.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(-1i64).to_le_bytes());
        out.extend_from_slice(&28u32.to_le_bytes());
        // IDB (20 octets)
        out.extend_from_slice(&BLOCK_IDB.to_le_bytes());
        out.extend_from_slice(&20u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // Ethernet
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&65_535u32.to_le_bytes());
        out.extend_from_slice(&20u32.to_le_bytes());
        // EPB
        let padded = (packet.len() + 3) & !3;
        let total = (32 + padded) as u32;
        let ticks = (u64::from(sec) * 1_000_000) + u64::from(usec);
        out.extend_from_slice(&BLOCK_EPB.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&((ticks & 0xFFFF_FFFF) as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(packet);
        out.resize(out.len() + padded - packet.len(), 0);
        out.extend_from_slice(&total.to_le_bytes());
        out
    }
}
