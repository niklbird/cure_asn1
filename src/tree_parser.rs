//! Construct a syntax tree from a parsed ASN.1 object.
use crate::{
    asn1_parser::encode_asn1_length,
    labeling::{label_tree, LabelObject},
    mutator::{self, Mutation},
    rpki::rpki_utils::{self},
    tree_paths::{CertificatePaths, MFTPaths, ROAPaths},
};

#[cfg(feature = "research")]
use research::prot;
use base64::{prelude::BASE64_STANDARD, Engine};
use serde_json::{json, Value as JsonValue};
use chrono::{DateTime, TimeZone, Utc};
use rand::prelude::SliceRandom;
use rand::Rng;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::from_utf8,
};
// use serde_json::{json, Value as JsonValue};

use crate::asn1_parser::Element;
use crate::labels::LabelName::{SignedObjectContentInfo, SignedObjectEncapContentInfo};
use crate::labeling::Label;
use crate::labels::LabelName;
use crate::rpki::rpki::ObjectType;

/// The ASN.1 Type Tag
// #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Copy)]
// pub struct Tag {
//     class: TagClass,
//     constructed: bool,
// }
//
// pub enum TagClass {
//     Universal(TypeTag),
//     Application(TypeTag),
//     ContextSpecific(u8),
// }

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Copy)]
pub enum TypeTag {
    // Boolean = 0x01,
    Integer = 0x02,
    BitString = 0x03,
    OctetString = 0x04,
    Null = 0x05,
    ObjectIdentifier = 0x06,
    // ObjectDescriptor = 0x07,
    // External = 0x08,
    // Real = 0x09,
    // Enumerated = 0x0a,
    // EmbeddedPdv = 0x0b,
    // RelativeOid = 0x0c,
    // Time = 0x0d,
    Sequence = 0x20 | 0x10, // constructed, 16
    Set = 0x20 | 0x11,      // constructed, 17
    // NumericString = 0x12,
    // PrintableString = 0x13,
    // TeletexString = 0x14,
    // VideotexString = 0x15,
    IA5String = 0x16,
    Implicit,
    TLV,
    Cont0,
}

type TypeId = u8;

impl From<TypeId> for TypeTag {
    fn from(value: TypeId) -> Self {
        match value {
            0x30 | 0x50 => Self::Sequence,
            0x31 | 0x51 => Self::Set,
            0x4 | 0x24 => Self::OctetString,
            0xA0 | 0xA1 | 0xA2 | 0xA3 | 0xA4 | 0xA5 | 0xA6 => Self::Implicit,
            _ => Self::TLV,
        }
    }
}

impl TypeTag {
    pub fn to_type_id(&self) -> u8 {
        match self {
            TypeTag::Sequence => 0x30, // int_to_hex(30),
            TypeTag::Set => 0x31, // int_to_hex(31),
            TypeTag::OctetString => 0x04, // int_to_hex(4),
            TypeTag::Implicit => 0x00, // int_to_hex(0),
            TypeTag::TLV => 0x00, // int_to_hex(0),
            TypeTag::Null => 0x05, // int_to_hex(5),
            TypeTag::BitString => 0x03, // int_to_hex(3),
            TypeTag::ObjectIdentifier => 0x06, // int_to_hex(6),
            TypeTag::Cont0 => 0x80, // int_to_hex(80),
            TypeTag::Integer => 0x02, // int_to_hex(2),
            TypeTag::IA5String => 0x22, // int_to_hex(22),
        }
    }

    pub fn from_type_id(id: u8) -> Self {
        match id {
            0x30 | 0x50 => Self::Sequence,
            0x31 | 0x51 => Self::Set,
            0x4 | 0x24 => Self::OctetString,
            0xA0 | 0xA1 | 0xA2 | 0xA3 | 0xA4 | 0xA5 | 0xA6 => Self::Implicit,
            _ => Self::TLV,
        }
    }

    /// Return whether this type is only a content type or a nested type
    pub fn is_content(&self) -> bool{
        match self{
            TypeTag::Sequence => false,
            TypeTag::Set => false,
            TypeTag::OctetString => true,
            TypeTag::Implicit => false,
            TypeTag::TLV => true,
            TypeTag::Null => true,
            TypeTag::BitString => true,
            TypeTag::ObjectIdentifier => true,
            TypeTag::Cont0 => true,
            TypeTag::Integer => true,
            TypeTag::IA5String => true,
            // _ => false,
        }
    }
}

#[deprecated]
pub fn id2type(id: u8) -> TypeTag {
    match id {
        30 => TypeTag::Sequence,
        31 => TypeTag::Set,
        4 => TypeTag::OctetString,
        0 => TypeTag::Implicit,
        3 => TypeTag::BitString,
        5 => TypeTag::Null,
        6 => TypeTag::ObjectIdentifier,
        80 => TypeTag::Cont0,
        _ => panic!("Error when converting id to type"),
    }
}

#[derive(Debug, Clone)]
pub struct SpecialTag {
    pub tag: u8,
    pub length: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Token {
    pub tag: TypeTag,
    pub tag_u: u8,
    pub length: usize,
    pub data: Vec<u8>,
    pub parent: usize,
    pub children: Vec<usize>,
    pub id: usize,
    pub visual_tag: Vec<u8>,
    pub tainted: bool,
    pub visual_length: usize,
    pub info: Option<Label>,
    pub manipulated: bool,
    pub manipulated_length: bool,
}

impl Token {
    pub fn is_root(&self) -> bool {
        self.id == 0
    }

    pub fn new(tag: TypeTag, length: usize, data: Vec<u8>, parent: usize, id: usize, tag_u: u8) -> Token {
        Token {
            tag: tag.clone(),
            length,
            data,
            parent,
            children: Vec::new(),
            id,
            tainted: false,
            tag_u,
            visual_length: length,
            info: None,
            manipulated: false,
            manipulated_length: false,
            visual_tag: vec![tag_u],
        }
    }

    pub fn set_length(&mut self, length: usize) {
        self.length = length;
        if !self.manipulated_length {
            self.visual_length = length;
        }
    }

    pub fn set_visual_length(&mut self, length: usize) {
        self.visual_length = length;
        self.manipulated_length = true;
        self.manipulated = true;
    }

    pub fn to_string_val(&self) -> (String, (u8, String, Vec<u8>), (usize, String, Vec<u8>), (String, String, String, Vec<u8>)) {
        let info_str = self.info.clone().map(|l| l.to_string()).unwrap_or_default();

        let tag_display = format!("{:?}", &self.visual_tag[0]);
        let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

        let len_display = format!("({} byte)", self.length);
        let len_val = (self.length, len_display, encode_asn1_length(self.length));

        let con_display = format!("{}", hex::encode(&self.data));
        let editable = editable_text(&self.data);
        let con_val = match from_utf8(&self.data){
            Ok(val) => (val.to_string(), val.to_string(), editable, self.data.clone()),
            Err(_) => (con_display.clone(), con_display, editable, self.data.clone())
        };
        (info_str, tag_val, len_val, con_val)
    }

    pub fn pretty_bitstring(&self, just_info: bool) -> String {
        if self.data.len() == 0{
            return "".to_string();
        }
        if let Some(label) = self.info.clone() {
            // parse_ip uses the AFI: 1 = IPv4, 2 = IPv6
            let ip_fam = if label.is_ipv4() {
                Some(1)
            } else if label.is_ipv6() {
                Some(2)
            } else {
                None
            };

            if let Some(fam) = ip_fam {
                let ip = rpki_utils::parse_ip(&self.data[1..].to_vec(), fam, self.data[0].into());
                if just_info{
                    return ip;
                }
                return format!("{} (0x{})", ip, hex::encode(&self.data));
            }

            if label.is_signature() {
                if just_info{
                    // Includes the unused-bits byte so the encoder's "0x" input restores it exactly
                    return format!("0x{}", hex::encode(&self.data));
                }
                return format!("{} (Signature)", hex::encode(&self.data));
            }
        }
        vec_to_bin(&self.data)
    }

    pub fn pretty_octetstring(&self) -> (String, String){
        if self.data.is_empty(){
            return ("".to_string(), "".to_string());
        }
        let human_readable = format!("0x{}", hex::encode(&self.data));

        if let Some(info) = self.info.clone() {
            if info.is_afi() {
                if self.data == [0, 1]{
                    return ("IPv4 (0x01)".to_string(), human_readable);
                }
                else if self.data == [0, 2]{
                    return ("IPv6 (0x02)".to_string(), human_readable);
                }
            }
        }
        (format!("0x{}", hex::encode(&self.data)), human_readable)
    }

    /// Formats UTCTime (YYMMDDHHMMSSZ) and GeneralizedTime (YYYYMMDDHHMMSSZ) for display.
    /// Two-digit UTCTime years follow RFC 5280: 50-99 -> 19YY, 00-49 -> 20YY.
    fn format_timestamp(&self, timestamp: &str) -> Option<String> {
        if !timestamp.is_ascii() || (timestamp.len() != 13 && timestamp.len() != 15) || !timestamp.ends_with('Z') {
            println!("Timestamp format invalid: {}", timestamp);
            return None; // Invalid format
        }

        let (year, rest) = if timestamp.len() == 13 {
            let yy = timestamp[0..2].parse::<i32>().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &timestamp[2..])
        } else {
            (timestamp[0..4].parse::<i32>().ok()?, &timestamp[4..])
        };
        let month = rest[0..2].parse::<u32>().ok()?;
        let day = rest[2..4].parse::<u32>().ok()?;
        let hour = rest[4..6].parse::<u32>().ok()?;
        let minute = rest[6..8].parse::<u32>().ok()?;
        let second = rest[8..10].parse::<u32>().ok()?;

        let dt = Utc.with_ymd_and_hms(year, month, day, hour, minute, second).single()?;
        Some(dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
    }

    /// Formats an ASN.1 TIME value (ISO 8601, extended RFC 3339 or basic YYYYMMDDHHMMSSZ form).
    fn format_iso_time(timestamp: &str) -> Option<String> {
        if let Ok(dt) = DateTime::parse_from_rfc3339(timestamp) {
            return Some(dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S UTC").to_string());
        }
        let naive = chrono::NaiveDateTime::parse_from_str(timestamp, "%Y%m%d%H%M%SZ").ok()?;
        Some(naive.and_utc().format("%Y-%m-%d %H:%M:%S UTC").to_string())
    }

    /// Returns: (What should be shown when clicked, what should be shown in overview, binary data for hex representation)
    pub fn to_string_pretty(&self) -> (String, (u8, String, Vec<u8>), (usize, String, Vec<u8>), (String, String, String, Vec<u8>)){
        let info_str = self.info.clone().map(|l| l.to_string()).unwrap_or_default();
        match self.tag_u {
            0x01 => {
                let tag_display = if self.tag_u == self.visual_tag[0] {
                    "BOOLEAN".to_string()
                } else {
                    format!("[tag {} (original BOOLEAN)]", self.visual_tag[0])
                };

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.length, len_display, encode_asn1_length(self.length));

                let (display, human_readble) = match self.data.as_slice() {
                    [] => ("".to_string(), "".to_string()),
                    [0xFF] => ("true".to_string(), "true".to_string()),
                    [0x00] => ("false".to_string(), "false".to_string()),
                    // Keep non-DER values editable without silently normalizing them
                    [b] => ("true (non-DER)".to_string(), format!("0x{:02x}", b)),
                    _ => (format!("0x{} (non-DER)", hex::encode(&self.data)), format!("0x{}", hex::encode(&self.data))),
                };

                let con_val = (hex::encode(&self.data), display, human_readble, self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0x30 | 0x50 => { // Sequence
                let dv = if self.tag_u == self.visual_tag[0] {
                    "SEQUENCE".to_string()
                } else {
                    format!("[tag {} (original SEQUENCE)]", self.visual_tag[0])
                };

                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} nodes)", self.children.len());
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = format!("");
                let con_val = ("".to_string(), con_display.clone(), con_display, vec![]);
                (info_str, tag_val, len_val, con_val)
            }
            0x31 | 0x51 => {
                // Set
                let dv = if self.tag_u == self.visual_tag[0] {
                    "SET".to_string()
                } else {
                    format!("[tag {} (original SET)]", self.visual_tag[0])
                };

                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} nodes)", self.children.len());
                let len_val = (self.length, len_display, encode_asn1_length(self.visual_length));

                let con_display = format!("");
                let con_val = ("".to_string(), con_display.clone(), con_display, vec![]);
                (info_str, tag_val, len_val, con_val)
            }
            0x04 | 0x24 => {
                // Octetstring
                let dv = if self.tag_u == self.visual_tag[0] {
                    "OCTETSTRING".to_string()
                } else {
                    format!("[tag {} (original OCTETSTRING)]", self.visual_tag[0])
                };

                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let (con_display, human_readable) = self.pretty_octetstring();

                // If it has children -> Content will be included over children
                let val = match self.children.len() > 0 {
                    true => vec![],
                    false => self.data.clone(),
                };

                let con_val = (hex::encode(&val), con_display, human_readable, val);
                (info_str, tag_val, len_val, con_val)
            }
            0x05 => { // Null
                let tag_display = if self.tag_u == self.visual_tag[0] {
                    "NULL".to_string()
                } else {
                    format!("[tag {} (original NULL)]", self.visual_tag[0])
                };

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.length, len_display, encode_asn1_length(self.visual_length));

                let con_display = hex::encode(&self.data);
                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0x06 | 0x26 => {
                // Oid
                let dv = if self.tag_u == self.visual_tag[0] {
                    "OBJECT IDENTIFIER".to_string()
                } else {
                    format!("[tag {} (original OBJECT IDENTIFIER)]", self.visual_tag[0])
                };

                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let oid= decode_oid_to_string(&self.data);
                let map = rpki_oid_map();
                let con_display = if map.contains_key(&oid.as_str()){
                     format!("{} ({})", map[&oid.as_str()], oid)
                }
                else{
                    oid.to_string()
                };
                let con_val = (con_display.clone(), con_display, oid.to_string(), self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0x02 | 0x0A => {
                // Integer / Enumerated
                let name = if self.tag_u == 0x02 { "INTEGER" } else { "ENUMERATED" };
                let dv = if self.tag_u == self.visual_tag[0] {
                    name.to_string()
                } else {
                    format!("[tag {} (original {})]", self.visual_tag[0], name)
                };
                let tag_display = dv;

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = der_int_to_decimal(&self.data);
                let con_val = (con_display.clone(), con_display.clone(), con_display.clone(), self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0xA0..=0xA6 => {
                // Implicit
                let counter = self.tag_u - 0xA0;
                let dv = if self.tag_u == self.visual_tag[0] {
                    format!("[{}]", counter)
                } else {
                    format!("[tag {} (original [{}])]", self.visual_tag[0], counter)
                };
                let tag_display = dv;

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} nodes)", self.children.len());
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = format!("");
                let con_val = ("".to_string(), con_display.clone(), con_display, vec![]);
                (info_str, tag_val, len_val, con_val)
            }
            0x0E | 0x2E => {
                // TIME
                let dv = if self.tag_u == self.visual_tag[0] {
                    "TIME".to_string()
                } else {
                    format!("[tag {} (original TIME)]", self.visual_tag[0])
                };
                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = "".to_string();
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let data_dec = from_utf8(&self.data).unwrap_or_default();
                let con_display = match Self::format_iso_time(data_dec) {
                    Some(d) => d,
                    None => return self.to_string_val(),
                };

                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());

                (info_str, tag_val, len_val, con_val)
            }
            0x17 | 0x37 => {
                // UTC Time
                let dv = if self.tag_u == self.visual_tag[0] {
                    "UTCTIME".to_string()
                } else {
                    format!("[tag {} (original UTCTIME)]", self.visual_tag[0])
                };
                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));
                let data_dec = from_utf8(&self.data).unwrap_or_default();

                let con_display = self.format_timestamp(data_dec).unwrap_or_else(|| data_dec.to_string());

                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());

                (info_str, tag_val, len_val, con_val)
            }
            0x18 | 0x38 => {
                // GeneralizedTime
                let dv = if self.tag_u == self.visual_tag[0] {
                    "GENERALIZEDTIME".to_string()
                } else {
                    format!("[tag {} (original GENERALIZEDTIME)]", self.visual_tag[0])
                };
                let tag_display = dv;
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));
                let data_dec = from_utf8(&self.data).unwrap_or_default();

                let con_display = self.format_timestamp(data_dec).unwrap_or_else(|| data_dec.to_string());

                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());

                (info_str, tag_val, len_val, con_val)
            }
            0x07 | 0x27 | 0x0C | 0x2C | 0x12..=0x16 | 0x32..=0x36 | 0x19..=0x1E | 0x39..=0x3E => {
                // String
                let dv = if self.tag_u == self.visual_tag[0] {
                    "STRING".to_string()
                } else {
                    format!("[tag {} (original STRING)]", self.visual_tag[0])
                };
                let tag_display = dv;

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.data.len().to_string());
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));
                let decoded = decode_asn1_string(self.tag_u, &self.data);
                let editable = match &decoded {
                    Some(text) if !text.starts_with("0x") => text.clone(),
                    _ => format!("0x{}", hex::encode(&self.data)),
                };
                let shown = decoded.unwrap_or_else(|| hex::encode(&self.data));

                let con_val = (shown.clone(), shown, editable, self.data.clone());
                (info_str,tag_val, len_val, con_val)
            }
            0x03 | 0x23 => {
                // BIT STRING
                let dv = if self.tag_u == self.visual_tag[0] {
                    "BITSTRING".to_string()
                } else {
                    format!("[tag {} (original BITSTRING)]", self.visual_tag[0])
                };
                let tag_display = dv;

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());
                let len_display = if self.data.len() == 0{format!(
                    "(0 bit)")} else{format!("({} bit)",
                    ((self.data.len() - 1) * 8).saturating_sub(self.data[0] as usize)
                )};
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let encoded = self.pretty_bitstring(false);
                let human_readable = self.pretty_bitstring(true);
                let con_val = (human_readable.clone(), encoded.to_string(), human_readable, self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0xD => { // Relative OID
                // TODO Proper handling of relative OID
                let tag_display = if self.tag_u == self.visual_tag[0] {
                    "RELATIVE OID".to_string()
                } else {
                    format!("[tag {} (original RELATIVE OID)]", self.visual_tag[0])
                };

                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = decode_subidentifiers(&self.data)
                    .map(|arcs| arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."))
                    .unwrap_or_else(|| format!("0x{}", hex::encode(&self.data)));
                let con_val = (con_display.clone(), con_display.clone(), con_display.clone(), self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0x09 => {
                let tag_display = if self.tag_u == self.visual_tag[0] {
                    "REAL".to_string()
                } else {
                    format!("[tag {} (original REAL)]", self.visual_tag[0])
                };
                let tag_val = (self.tag_u, tag_display, self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = decode_real(&self.data).unwrap_or_else(|| format!("0x{}", hex::encode(&self.data)));
                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            0x1F if self.visual_tag.len() == 2 && (31..=34).contains(&self.visual_tag[1]) => {
                // Universal types with tag numbers >= 31 use a two byte identifier (0x1F, number).
                // The frontend identifies them by their tag number, so report that as the tag value.
                let number = self.visual_tag[1];
                let name = match number { 31 => "DATE", 32 => "TIME-OF-DAY", 33 => "DATE-TIME", _ => "DURATION" };
                let tag_val = (number, name.to_string(), self.visual_tag.clone());

                let len_display = format!("({} byte)", self.visual_length);
                let len_val = (self.visual_length, len_display, encode_asn1_length(self.visual_length));

                let con_display = from_utf8(&self.data).ok()
                    .and_then(|raw| format_high_tag_time(number, raw))
                    .unwrap_or_else(|| editable_text(&self.data));
                let con_val = (con_display.clone(), con_display.clone(), con_display, self.data.clone());
                (info_str, tag_val, len_val, con_val)
            }
            _ => {
                self.to_string_val()
            }
        }
    }
}

/// Text for the edit field of content without a type specific representation: printable
/// UTF-8 as is, everything else (and text that itself starts with "0x") as "0x"-prefixed hex.
pub fn editable_text(data: &[u8]) -> String {
    match from_utf8(data) {
        Ok(text) if !text.starts_with("0x")
            && !text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => text.to_string(),
        _ if data.is_empty() => String::new(),
        _ => format!("0x{}", hex::encode(data)),
    }
}

/// Decodes the character string types. BMPString is UTF-16BE, UniversalString UTF-32BE,
/// all others are treated as UTF-8 (a superset of the ASCII based types).
pub fn decode_asn1_string(tag: u8, data: &[u8]) -> Option<String> {
    match tag {
        0x1E => {
            if data.len() % 2 != 0 { return None; }
            let units: Vec<u16> = data.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16(&units).ok()
        }
        0x1C => {
            if data.len() % 4 != 0 { return None; }
            data.chunks(4)
                .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
                .collect::<Option<String>>()
        }
        _ => from_utf8(data).ok().map(|s| s.to_string()),
    }
}

/// Decodes a two's complement big-endian INTEGER of any size to decimal.
pub fn der_int_to_decimal(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let negative = data[0] & 0x80 != 0;
    let mut magnitude = data.to_vec();
    if negative {
        // Two's complement negation: invert and add one
        for b in magnitude.iter_mut() { *b = !*b; }
        for b in magnitude.iter_mut().rev() {
            let (v, overflow) = b.overflowing_add(1);
            *b = v;
            if !overflow { break; }
        }
    }
    // Repeated division by 10 on the base-256 digits
    let mut digits = vec![];
    while magnitude.iter().any(|b| *b != 0) {
        let mut rem = 0u32;
        for b in magnitude.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push((b'0' + rem as u8) as char);
    }
    if digits.is_empty() {
        digits.push('0');
    }
    if negative {
        digits.push('-');
    }
    digits.iter().rev().collect()
}

/// Splits base-128 encoded subidentifiers (OID / RELATIVE-OID content).
/// Returns None for truncated encodings or values that do not fit into 128 bit.
pub fn decode_subidentifiers(encoded: &[u8]) -> Option<Vec<u128>> {
    let mut arcs = vec![];
    let mut value: u128 = 0;
    let mut in_progress = false;
    for &byte in encoded {
        if value >> 121 != 0 {
            return None;
        }
        value = (value << 7) | (byte & 0x7F) as u128;
        in_progress = byte & 0x80 != 0;
        if !in_progress {
            arcs.push(value);
            value = 0;
        }
    }
    if in_progress { None } else { Some(arcs) }
}

/// Decodes an X.690 REAL (binary, decimal and special values) for display.
pub fn decode_real(data: &[u8]) -> Option<String> {
    let first = *data.first()?;
    if data.len() == 1 {
        return match first {
            0x40 => Some("inf".into()),
            0x41 => Some("-inf".into()),
            0x42 => Some("nan".into()),
            0x43 => Some("-0".into()),
            _ => None,
        };
    }
    if first & 0x80 == 0 {
        // Decimal encoding (ISO 6093 NR1/NR2/NR3)
        if first & 0x40 != 0 || !(1..=3).contains(&(first & 0x3F)) { return None; }
        let text = from_utf8(&data[1..]).ok()?.trim().replace(',', ".");
        let v = text.parse::<f64>().ok()?;
        return Some(v.to_string());
    }
    let sign = if first & 0x40 != 0 { -1.0 } else { 1.0 };
    let base: f64 = match (first >> 4) & 0x03 { 0 => 2.0, 1 => 8.0, 2 => 16.0, _ => return None };
    let scale = ((first >> 2) & 0x03) as i32;
    let (exp_len, exp_start) = match first & 0x03 {
        3 => (*data.get(1)? as usize, 2),
        n => (n as usize + 1, 1),
    };
    let exp_bytes = data.get(exp_start..exp_start + exp_len)?;
    if exp_bytes.is_empty() || exp_bytes.len() > 4 { return None; }
    let mut exponent: i64 = if exp_bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for b in exp_bytes { exponent = (exponent << 8) | *b as i64; }
    let mantissa_bytes = &data[exp_start + exp_len..];
    if mantissa_bytes.len() > 8 { return None; }
    let mut mantissa: u64 = 0;
    for b in mantissa_bytes { mantissa = (mantissa << 8) | *b as u64; }
    let v = sign * mantissa as f64 * 2f64.powi(scale) * base.powf(exponent as f64);
    Some(v.to_string())
}

/// Shows DATE / TIME-OF-DAY / DATE-TIME / DURATION content in the notation the editor accepts.
fn format_high_tag_time(number: u8, raw: &str) -> Option<String> {
    match number {
        31 => chrono::NaiveDate::parse_from_str(raw, "%Y%m%d").ok().map(|d| d.format("%Y-%m-%d").to_string()),
        32 => chrono::NaiveTime::parse_from_str(raw, "%H%M%S").ok().map(|t| t.format("%H:%M:%S").to_string()),
        33 => chrono::NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S").ok().map(|t| t.format("%Y-%m-%dT%H:%M:%S").to_string()),
        34 if !raw.is_empty() => Some(format!("P{}", raw)),
        _ => None,
    }
}

// TODO: could be merged with ObjectType
#[derive(Copy, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, Debug)]
pub enum Asn1ObjType {
    SignedObj(SObjType),
    /// Certificate [RFC6487](https://datatracker.ietf.org/doc/rfc6487/)
    Cert,
    /// TLS Certificate
    Tls,
    /// Certificate Revocation List [RFC6487](https://datatracker.ietf.org/doc/rfc6487)
    Crl,

    IRoa,
    IMft,
}

impl Asn1ObjType {
    pub(crate) fn is_signed_obj(&self) -> bool {
        match self {
            Self::SignedObj(_) => true,
            _ => false,
        }
    }

    pub fn filename_extension(&self) -> &str {
        match self {
            Self::SignedObj(ect) => ect.filename_extension(),
            Self::Cert => "cer",
            Self::Tls => "tls",
            Self::Crl => "crl",
            Self::IRoa => "iroa",
            Self::IMft => "imft",
        }
    }
}

impl From<ObjectType> for Option<Asn1ObjType> {
    fn from(value: ObjectType) -> Self {
        use {Asn1ObjType::*, SObjType::*};
        match value {
            ObjectType::ROA => Some(SignedObj(Roa)),
            ObjectType::MFT => Some(SignedObj(Mft)),
            ObjectType::CERTCA => Some(Cert),
            ObjectType::CERTEE => Some(Cert),
            ObjectType::CERTROOT => Some(Cert),
            ObjectType::CRL => Some(Crl),
            ObjectType::ASA => Some(SignedObj(Aspa)),
            ObjectType::GBR => Some(SignedObj(Gbr)),
            ObjectType::UNKNOWN => None,
            ObjectType::NOTIFICATION => None,
            ObjectType::SNAPSHOT => None,
            ObjectType::DELTA => None,
            ObjectType::IROA => Some(IRoa),
            ObjectType::IMFT => Some(IMft),
            ObjectType::ICRL => None,
            ObjectType::IGBR => None,
            ObjectType::ICER => None,
        }
    }
}

#[derive(Copy, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, Debug)]
pub enum SObjType {
    /// Route Origin Authorization [RFC9582](https://datatracker.ietf.org/doc/rfc9582/)
    Roa,
    // IRoa,
    // SRoa,
    // RRoa,
    /// Manifest [RFC9286](https://datatracker.ietf.org/doc/rfc9286/)
    Mft,
    // IMft,
    /// Ghostbuster Record [RFC6493](https://datatracker.ietf.org/doc/rfc6493/)
    Gbr,
    /// Autonomous System Authorization [RFC Draft](https://datatracker.ietf.org/doc/draft-ietf-sidrops-aspa-profile/)
    Aspa,
}

impl SObjType {
    pub fn filename_extension(&self) -> &str {
        match self {
            Self::Roa => "roa",
            // Self::IRoa => "iroa",
            // Self::SRoa => "sroa",
            // Self::RRoa => "rroa",
            Self::Mft => "mft",
            // Self::IMft => "imft",
            Self::Gbr => "gbr",
            Self::Aspa => "asa",
        }
    }
}

/// `Label` is a struct, and JSON object keys must be strings, so the label map is
/// serialized as a list of `(label, id)` pairs instead of a JSON object.
mod label_map {
    use super::Label;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;

    pub fn serialize<S: Serializer>(map: &HashMap<Label, usize>, s: S) -> Result<S::Ok, S::Error> {
        let mut entries: Vec<(&Label, &usize)> = map.iter().collect();
        // Sort so the same tree always produces the same JSON.
        entries.sort();
        entries.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<HashMap<Label, usize>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Pairs(Vec<(Label, usize)>),
            // Stores written before this change: only an empty map could ever be serialized.
            LegacyEmpty(HashMap<String, usize>),
        }
        Ok(match Repr::deserialize(d)? {
            Repr::Pairs(pairs) => pairs.into_iter().collect(),
            Repr::LegacyEmpty(_) => HashMap::new(),
        })
    }
}

/// An arbitrary representation of an ASN.1 token tree.
#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Tree {
    pub tokens: HashMap<usize, Token>,
    pub cur_index: usize,
    // pub obj_type: Option<TreeObjType>,

    // This is only for identifying if a parsed name is issuer or subject in labeling
    pub first_name: bool,
    pub first_algoid: bool,
    pub first_rsa: bool,

    /// Map a label to an ID
    #[serde(with = "label_map")]
    pub labels: HashMap<Label, usize>,
    pub mutations: Vec<Mutation>,
    pub additional_info: HashMap<String, Vec<u8>>,
    pub root_id: usize,
}

impl Tree {
    pub fn new() -> Tree {
        Tree {
            tokens: HashMap::new(),
            cur_index: 0,
            first_name: true,
            first_algoid: true,
            first_rsa: true,
            labels: HashMap::new(),
            mutations: Vec::new(),
            additional_info: HashMap::new(),
            root_id: 0,
        }
    }

    /// Build a JSON representation of the subtree rooted at `node_id`.
    ///
    /// Every node becomes an object carrying the name of the field (its label, or the node id if
    /// the node carries no label), the node id and, for content nodes, the pretty printed content.
    /// The tag byte and the hex encoded content are stored as well, so that a tree written with
    /// this function can be read back in with [`Tree::from_json`].
    // pub fn to_json(&self, node_id: usize) -> JsonValue {
    //     let node = match self.get_node(node_id) {
    //         Some(node) => node,
    //         None => return JsonValue::Null,
    //     };

    //     let name = node
    //         .info
    //         .clone()
    //         .map(|l| format!("{}.{}", l.name.short_label(), l.index))
    //         .unwrap_or_else(|| node_id.to_string());

    //     let mut obj = serde_json::Map::new();
    //     obj.insert("name".to_string(), json!(name));
    //     obj.insert("id".to_string(), json!(node.id));
    //     obj.insert("tag".to_string(), json!(node.tag_u));
    //     obj.insert("type".to_string(), json!(format!("{:?}", node.tag)));

    //     if let Some(label) = &node.info {
    //         if let Ok(label) = serde_json::to_value(label) {
    //             obj.insert("label".to_string(), label);
    //         }
    //     }

    //     // Nodes with children hold their value in the children, only leaf content nodes carry
    //     // content of their own.
    //     if node.tag.is_content() && node.children.is_empty() {
    //         let (_, _, _, con_val) = node.to_string_pretty();
    //         obj.insert("content".to_string(), json!(con_val.1));
    //         obj.insert("content_human".to_string(), json!(con_val.2));
    //         obj.insert("data".to_string(), json!(hex::encode(&node.data)));
    //     }

    //     if !node.children.is_empty() {
    //         let children: Vec<JsonValue> = node.children.iter().map(|c| self.to_json(*c)).collect();
    //         obj.insert("children".to_string(), json!(children));
    //     }

    //     JsonValue::Object(obj)
    // }

    /// Serialize the whole tree into a pretty printed JSON string.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string_pretty(&self.to_json(self.root_id)).unwrap_or_default()
    }

    /// Read an object back from the JSON produced by [`Tree::to_json`].
    pub fn from_json(json: &str) -> Result<Tree, String> {
        let value: JsonValue = serde_json::from_str(json).map_err(|e| format!("Invalid JSON: {}", e))?;
        Tree::from_json_value(&value)
    }

    /// Read an object back from an already parsed JSON value, see [`Tree::from_json`].
    pub fn from_json_value(value: &JsonValue) -> Result<Tree, String> {
        let mut tree = Tree::new();
        let root_id = tree.node_from_json(value, None)?;

        tree.root_id = root_id;
        tree.cur_index = tree.tokens.keys().max().cloned().unwrap_or(0);
        // The lengths are not part of the JSON, they are recomputed from the content instead.
        tree.fix_sizes(false);

        Ok(tree)
    }

    /// Restore a single node and, recursively, all its children.
    // fn node_from_json(&mut self, value: &JsonValue, parent: Option<usize>) -> Result<usize, String> {
    //     let obj = value
    //         .as_object()
    //         .ok_or_else(|| "Expected a JSON object for every node".to_string())?;

    //     let id = obj
    //         .get("id")
    //         .and_then(|v| v.as_u64())
    //         .ok_or_else(|| "Node is missing the field `id`".to_string())? as usize;

    //     let tag = obj
    //         .get("tag")
    //         .and_then(|v| v.as_u64())
    //         .ok_or_else(|| format!("Node {} is missing the field `tag`", id))? as u8;

    //     if self.tokens.contains_key(&id) {
    //         return Err(format!("Duplicate node id {}", id));
    //     }

    //     let data = match obj.get("data").and_then(|v| v.as_str()) {
    //         Some(data) => {
    //             hex::decode(data).map_err(|e| format!("Node {} has invalid content: {}", id, e))?
    //         }
    //         None => Vec::new(),
    //     };

    //     // The root is its own parent, just like in a freshly parsed tree.
    //     let parent = parent.unwrap_or(id);

    //     let mut token = Token::new(TypeTag::from_type_id(tag), data.len(), data, parent, id, tag);
    //     token.visual_tag = vec![tag];

    //     if let Some(label) = obj.get("label").filter(|l| !l.is_null()) {
    //         let label: Label = serde_json::from_value(label.clone())
    //             .map_err(|e| format!("Node {} has an invalid label: {}", id, e))?;
    //         self.labels.insert(label.clone(), id);
    //         token.info = Some(label);
    //     }

    //     self.tokens.insert(id, token);

    //     if let Some(children) = obj.get("children").and_then(|v| v.as_array()) {
    //         let mut child_ids = Vec::with_capacity(children.len());
    //         for child in children {
    //             child_ids.push(self.node_from_json(child, Some(id))?);
    //         }
    //         self.tokens.get_mut(&id).unwrap().children = child_ids;
    //     }

    //     Ok(id)
    // }



    pub fn remove_node_by_label(&mut self, label: &Label){
        if let Some(val) = self.labels.get(label){
            self.tokens.remove(val);
        }
    }

    pub fn add_node(&mut self, tag: u8, content: Vec<u8>, parent: usize, label: Option<Label>, child_position: Option<usize>) -> usize {
        let new_id = self.cur_index + 1;
        let mut token = Token::new(TypeTag::from_type_id(tag), content.len(), content, parent, new_id, tag);

        token.visual_tag = vec![tag];
        token.info = label.clone();
        token.tainted = true;

        if let Some(label) = label {
            self.labels.insert(label.clone(), new_id);
        }
        self.tokens.insert(new_id, token);

        if child_position.is_none() {
            self.tokens.get_mut(&parent).unwrap().children.push(new_id);
        }
        else{
            let child_position = child_position.unwrap();
            let parent = self.tokens.get_mut(&parent).unwrap();
            if child_position >= parent.children.len(){
                parent.children.push(new_id);
            }
            else{
                parent.children.insert(child_position, new_id);
            }
        }

        self.taint_parents(new_id);

        self.cur_index += 1;
        self.fix_sizes(true);
        new_id
    }

    pub fn remove_taint(&mut self) {
        for t in self.tokens.values_mut() {
            t.tainted = false;
        }
    }

    pub fn mutate(&mut self) {
        mutator::mutate_tree(self, 1);
    }

    pub fn get_root(&self) -> &Token {
        let t = self.tokens.get(&self.root_id);
        if t.is_none(){
            println!("Was none {:?}", self.tokens.len());
            panic!();
        }
        return t.unwrap();
    }

    pub fn add_token_from_data(&mut self, data: Vec<u8>, tag: u8, parent: usize, label: Option<Label>) -> usize {
        let len = data.len();
        // let len_bytes = encode_asn1_length(len).len();
        // let total_len = 1 + len_bytes + len;

        let new_id = self.tokens.keys().max().unwrap_or(&0) + 1;
        let typ = match tag{
            48 => TypeTag::Sequence,
            49 => TypeTag::Set,
            4 => TypeTag::OctetString,
            _ => TypeTag::TLV,

        };
        let new_token = Token::new(typ, len, data.clone(), parent, new_id, tag);
        self.tokens.insert(new_id, new_token);
        self.tokens.get_mut(&parent).unwrap().children.push(new_id);
        if label.is_some(){
            self.labels.insert(label.unwrap(), new_id);
        }
        return new_id;
    }


    pub fn get_node(&self, id: usize) -> Option<&Token> {
        self.tokens.get(&id)
    }

    pub fn get_node_mut(&mut self, id: usize) -> Option<&mut Token> {
        self.tokens.get_mut(&id)
    }

    pub fn random_token_id(&self) -> usize {
        let mut rng = rand::thread_rng();
        let keys: Vec<usize> = self.tokens.keys().cloned().collect();
        let random_index = rng.gen_range(0..keys.len());
        keys[random_index]
    }


    /// This token ID selection favors TLV tokens, as they usually contain the content and are therefore the most interesting.
    pub fn guided_token_id(&self) -> usize {
        let mut rng = rand::thread_rng();

        let random_index = rng.gen_range(0..24);

        if random_index == 0 { // Make actual random very rare
            return self.random_token_id();
        } else {
            let mut list = Vec::with_capacity(self.tokens.len());
            for tok in self.tokens.keys() {
                if self.tokens[tok].children.len() == 0 { // Only include fields without children
                    list.push(tok);
                }
            }

            if list.len() == 0 {
                return self.random_token_id();
            }
            let random_ind = rng.gen_range(0..list.len());
            return *list[random_ind];
        }
    }

    /// Select a random token, but emphasize encapContentInfo since that is interesting for RPKI objects
    pub fn splice_token_id(&self) -> usize {
        let old_cure = true;
        let probs = vec![0, 0, 0, 1];

        if probs.choose(&mut rand::thread_rng()).unwrap() == &1 && !old_cure {
            return self.random_token_id();
        } else {
            let label = Label::new(SignedObjectEncapContentInfo, 0);
            if let Some(id) = self.get_node_by_label(&label).map(|t| t.id) {
                let ancestors = self.get_offspring_ids(id);

                if ancestors.len() == 0 {
                    return self.random_token_id();
                }
                let rnd = rand::thread_rng().gen_range(0..ancestors.len());

                return *ancestors.iter().nth(rnd).unwrap();
            } else {
                return self.random_token_id();
            }
        }
    }

    pub fn remove_child_id_in_parent(&mut self, id: usize) {
        if id == self.root_id {
            return;
        }
        if !self.tokens.contains_key(&id) {
            return;
        }
        let parent_id = self.get_parent(id);
        if !self.tokens.contains_key(&parent_id) {
            return;
        }

        let tok = self.tokens.get_mut(&parent_id).unwrap();

        let mut to_remove = vec![];
        for (c, el) in tok.clone().children.iter().enumerate() {
            if el == &id {
                to_remove.push(c);
            }
        }

        // Necessary to remove from back to front since otherwise the indices shift
        to_remove.sort();
        to_remove.reverse();

        for v in to_remove {
            tok.children.remove(v);
        }
    }

    pub fn get_child_id_in_parent(&self, id: usize) -> usize {
        let parent_id = self.get_parent(id);
        for (c, el) in self.tokens[&parent_id].children.iter().enumerate() {
            if el == &id {
                return c;
            }
        }

        // This should never happen...
        println!(
            "ERROR: ID is not a child of the parent {}, parent {}",
            id, parent_id
        );
        return 0;
    }

    pub fn get_node_path(&self, id: usize) -> Vec<usize> {
        let mut next_id = id;
        let mut ret = vec![];

        while next_id != self.root_id {
            let loc = self.get_child_id_in_parent(next_id);
            ret.push(loc);
            next_id = self.get_parent(next_id);
        }
        ret.reverse();
        ret
    }

    pub fn get_node_from_node_path(&self, path: &Vec<usize>) -> usize {
        let mut cur_id = 0;
        for p in path {
            let children = &self.get_node(cur_id).unwrap().children;
            if children.len() == 0 {
                return cur_id;
            }
            if p >= &children.len() {
                cur_id = *children.last().unwrap();
            } else {
                cur_id = children[*p];
            }
        }
        cur_id
    }

    pub fn insert_new_nodes(
        &mut self,
        node_id: usize,
        new_nodes: &HashMap<usize, Token>,
        current_index: &mut usize,
        parent_id: usize,
    ) {
        let mut tok = new_nodes.get(&node_id).unwrap().clone();
        tok.id = *current_index;
        tok.parent = parent_id;

        self.tokens.insert(*current_index, tok.clone());
        if let Some(label) = tok.info {
            self.labels.insert(label, *current_index);
        }

        *current_index += 1;

        let mut direct_children = Vec::with_capacity(tok.children.len());
        for c in &tok.children {
            direct_children.push(*current_index);
            self.insert_new_nodes(*c, new_nodes, current_index, tok.id);
        }
        self.tokens.get_mut(&tok.id).unwrap().children = direct_children;
    }

    pub fn splice_tree(
        &mut self,
        node_id: usize,
        new_nodes: &HashMap<usize, Token>,
        new_node_id: usize,
    ) {
        let offspring = self.get_offspring_ids(node_id);
        for v in offspring {
            if let Some(label) = &self.tokens[&v].info {
                self.labels.remove(label);
            }
            let was_smth = self.tokens.remove(&v);
            if was_smth.is_none() {
                // This should never happen..
                unreachable!("\n\n Removing didnt work {}", v);
            }
        }

        if let Some(label) = &self.tokens.get(&node_id).unwrap().info {
            self.labels.remove(label);
        }
        let parent = self.tokens.get_mut(&node_id).unwrap().parent;
        *self.tokens.get_mut(&node_id).unwrap() = new_nodes[&new_node_id].clone();
        if let Some(label) = &new_nodes[&new_node_id].info {
            self.labels.insert(label.clone(), node_id);
        }

        // Find next insertion location
        let max_key = self.tokens.keys().max().unwrap();
        let mut insertion_location = max_key + 1;

        // Need to make this first here before calling the function since the first node has a different ID than the rest
        let mut direct_children = Vec::with_capacity(new_nodes[&new_node_id].children.len());
        for child in &new_nodes[&new_node_id].children {
            direct_children.push(insertion_location);
            self.insert_new_nodes(*child, new_nodes, &mut insertion_location, node_id);
        }
        self.tokens.get_mut(&node_id).unwrap().children = direct_children;
        self.tokens.get_mut(&node_id).unwrap().parent = parent;

        self.tokens.get_mut(&node_id).unwrap().tainted = true;
        self.tokens.get_mut(&node_id).unwrap().manipulated = true;

        self.taint_children(node_id, true);
    }

    pub fn shuffle(&mut self) {
        let mut rng = rand::thread_rng();
        let mut keys: Vec<usize> = self.tokens.keys().cloned().collect();
        let prev_keys = keys.clone();
        keys.shuffle(&mut rng);

        let mut new_tokens = HashMap::new();
        for (k, el) in prev_keys.iter().enumerate() {
            let prev_id = el;
            let new_id = keys[k];

            let mut tok = self.tokens.get(&prev_id).unwrap().clone();
            // Get token that is currently at location where the token will be placed and get its children
            let prev_children = self.tokens[&new_id].children.clone();
            let prev_parent = self.tokens[&new_id].parent;

            tok.tag = TypeTag::TLV;
            tok.tag_u = 0;
            tok.id = new_id;
            tok.children = prev_children;
            tok.parent = prev_parent;

            if new_id == 0 {
                println!("Children length {}", tok.children.len());
            }
            new_tokens.insert(new_id, tok);
        }
        self.tokens = new_tokens;
        self.fix_sizes(false);
    }

    pub fn node_manipulated_by_label(&self, label: &Label) -> bool {
        let id = self.labels.get(label);

        match id {
            Some(id) => {
                if !self.tokens.contains_key(&id) {
                    return true;
                }
                
                return self.tokens.get(id).unwrap().manipulated;
            }
            None => {
                return true;
            }
        }
    }

    pub fn set_node_manipulated(&mut self, id: usize, manipulated: bool) {
        self.tokens.get_mut(&id).unwrap().manipulated = manipulated;
    }

    pub fn set_node_manipulated_by_label(&mut self, label: &Label, manipulated: bool) {
        let tok = self.get_node_by_label(label);
        if tok.is_none(){
            return;
        }

        let id = tok.unwrap().id;
        self.tokens.get_mut(&id).unwrap().manipulated = manipulated;
    }


    pub fn get_ancestors(&self, id: usize) -> Vec<&Token> {
        let mut ancestors = Vec::new();
        let mut cur_id = id;
        while cur_id != self.root_id {
            let anc = self.tokens.get(&cur_id).unwrap();
            cur_id = anc.parent;

            ancestors.push(self.tokens.get(&cur_id).unwrap());
        }
        ancestors
    }

    // keeps id in tree but removes all children
    pub fn deep_delete_children(&mut self, id: usize) {
        let ids = self.get_offspring_ids(id);
        for i in ids {
            self.remove_child_id_in_parent(i);
            if let Some(label) = &self.tokens[&i].info {
                self.labels.remove(label);
            }
            self.tokens.remove(&i).unwrap();
        }
    }

    pub fn deep_delete(&mut self, id: usize) {
        self.deep_delete_children(id);
        self.remove_child_id_in_parent(id);

        if self.tokens.contains_key(&id) {
            if let Some(label) = &self.tokens[&id].info {
                self.labels.remove(label);
            }
            self.tokens.remove(&id).unwrap();
        }
    }

    pub fn get_offspring_tokens(&self, id: usize) -> HashMap<usize, Token> {
        let mut ret = HashMap::new();
        ret.insert(id, self.tokens[&id].clone());

        for child in &self.tokens[&id].children {
            let new_map = self.get_offspring_tokens(*child);
            ret.extend(new_map);
        }
        ret
    }

    pub fn get_offspring_ids(&self, id: usize) -> HashSet<usize> {
        let mut ret = HashSet::new();

        if !self.tokens.contains_key(&id) {
            return ret;
        }
        for child in &self.tokens[&id].children {
            ret.insert(*child);

            let new_ids = self.get_offspring_ids(*child);
            ret.extend(new_ids);
        }
        ret
    }

    pub fn get_parent(&self, id: usize) -> usize {
        self.get_node(id).unwrap().parent
    }

    pub fn taint_parents(&mut self, id: usize) {
        let mut cur_node = id;

        // Iterate parents and taint them
        while cur_node != self.root_id {
            let parent_id = self.get_parent(cur_node);
            self.tokens.get_mut(&parent_id).unwrap().tainted = true;
            cur_node = parent_id;
        }
    }

    pub fn taint_children(&mut self, id: usize, manipulated: bool) {
        let mut cur_node = id;

        // Iterate children and taint them
        while self.tokens.get(&cur_node).unwrap().children.len() > 0 {
            let children = self.tokens.get(&cur_node).unwrap().children.clone();
            for c in children {
                self.tokens.get_mut(&c).unwrap().tainted = true;
                if manipulated {
                    self.tokens.get_mut(&c).unwrap().manipulated = true;
                }
                cur_node = c;
            }
        }
    }

    pub fn change_node(&mut self, id: usize, new: Token) {
        self.taint_parents(id);
        self.tokens.insert(id, new);
    }

    pub fn generate_tree(obj: Element, typ: Option<Asn1ObjType>) -> Tree {
        Tree::generate_tree_index(obj, typ, 0)
    }

    pub fn get_all_oids(&self) -> HashSet<String> {
        let mut oids = HashSet::new();
        for t in self.tokens.values() {
            if t.tag_u == 6 {
                oids.insert(decode_oid_to_string(&t.data));
            }
        }
        oids
    }

    pub fn infer_own_type(&self)-> Option<Asn1ObjType> {
        Tree::infer_type(self)
    }

    /// Given a ASN.1 token `tree`, infer the [`Asn1ObjType`] of this tree based on the contained
    /// OIDs.
    pub fn infer_type(tree: &Self) -> Option<Asn1ObjType> {
        let all_oids = tree.get_all_oids();

        let mut known_oids = HashMap::new();
        known_oids.insert("1.2.840.113549.1.9.16.1.24", SObjType::Roa);
        known_oids.insert("1.2.840.113549.1.9.16.1.26", SObjType::Mft);
        known_oids.insert("1.2.840.113549.1.9.16.1.35", SObjType::Gbr);
        known_oids.insert("1.2.840.113549.1.9.16.1.49", SObjType::Aspa);
        //
        // known_oids.insert("1.2.840.113549.1.9.16.1.44", SObjType::IRoa);
        // known_oids.insert("1.2.840.113549.1.9.16.1.46", SObjType::IMft);

        if all_oids.contains("1.2.840.113549.1.7.2") {
            // SignedData
            for (&oid, &val) in known_oids.iter() {
                if all_oids.contains(oid) {
                    return Some(Asn1ObjType::SignedObj(val));
                }
            }

            return None;
        }

        if all_oids.contains("2.5.29.20") {
            // CRL Number Extension
            return Some(Asn1ObjType::Crl);
        }

        if tree.get_root().children.len() == 3 {
            let children = tree.get_root().children.clone();
            if tree.tokens.get(&children[0]).unwrap().children.len() > 3 && tree.tokens.get(&children[2]).unwrap().tag_u == 3 && tree.tokens.get(&children[2]).unwrap().data.len() > 255{
                return if all_oids.contains("1.3.6.1.5.5.7.48.10") {
                    Some(Asn1ObjType::Cert)
                } else {
                    Some(Asn1ObjType::Tls)
                }
            }
        }
        None
    }

    pub fn generate_tree_index(
        obj: Element,
        mut typ: Option<Asn1ObjType>,
        start_index: usize,
    ) -> Tree {
        let mut tree = Tree::new();
        tree.cur_index = start_index;
        tree.root_id = start_index;
        tree.create_tree(obj, None);

        if tree.tokens.len() == 0{
            return tree;
        }
        tree.fix_sizes(false);

        if typ.is_none() {
            // tree.obj_type = Tree::infer_type(&tree);
            typ = Tree::infer_type(&tree);
        }

        if let Some(obj_type) = typ {
            tree.label_tree(obj_type);
        }
        tree
    }

    fn create_tree(&mut self, obj: Element, parent_id: Option<usize>) -> usize {
        let parent = match parent_id {
            Some(id) => id,
            None => self.cur_index,
        };
        match obj {
            Element::Sequence(seq) => {
                let new_id = self.cur_index;

                let mut token =
                    Token::new(TypeTag::Sequence, seq.total_len, vec![], parent, new_id, seq.tag);
                token.tag_u = seq.tag;

                self.cur_index += 1;

                for item in seq.value {
                    token.children.push(self.create_tree(item, Some(new_id)));
                }
                self.tokens.insert(new_id, token);

                return new_id;
            }
            Element::TLV(t) => {
                let new_id = self.cur_index;

                let mut token = Token::new(TypeTag::TLV, t.total_len, t.value, parent, new_id, t.tag);
                token.tag_u = t.tag;
                token.visual_tag = vec![t.tag];

                self.cur_index += 1;

                self.tokens.insert(new_id, token);

                return new_id;
            }
            Element::Set(set) => {
                let new_id = self.cur_index;

                let mut token = Token::new(TypeTag::Set, set.total_len, vec![], parent, new_id, set.tag);
                token.tag_u = set.tag;

                self.cur_index += 1;

                for item in set.value {
                    token.children.push(self.create_tree(item, Some(new_id)));
                }

                self.tokens.insert(new_id, token);

                return new_id;
            }
            Element::OctetString(o) => {
                let new_id = self.cur_index;

                let mut token =
                    Token::new(TypeTag::OctetString, o.total_len, vec![], parent, new_id, o.tag);
                token.tag_u = o.tag;

                self.cur_index += 1;

                if o.value.is_some() {
                    token
                        .children
                        .push(self.create_tree(*o.value.unwrap(), Some(new_id)));
                } else {
                    token.data = o.data;
                }
                self.tokens.insert(new_id, token);

                return new_id;
            }
            Element::Implicit(im) => {
                let new_id = self.cur_index;

                let mut token = Token::new(TypeTag::Implicit, im.total_len, vec![], parent, new_id, im.tag);
                token.tag_u = im.tag;
                token.visual_tag = vec![im.tag.into()];

                self.cur_index += 1;

                for v in im.value {
                    token.children.push(self.create_tree(v, Some(new_id)));
                }

                self.tokens.insert(new_id, token);

                return new_id;
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        if self.additional_info.contains_key("havocc") {
            return self.additional_info.get("havocc").unwrap().clone();
        }
        if self.tokens.len() == 0{
            return vec![];
        }
        let root = self.get_root();
        let mut data = self.encode_node(root);
        if self.additional_info.contains_key("min_size") {
            while data.len() < self.additional_info.get("min_size").unwrap()[0].into() {
                data.push(0);
            }
        }

        data
    }


    pub fn encode_b64(&self) -> String {
        let root = self.get_root();
        let data = self.encode_node(root);
        return BASE64_STANDARD.encode(data);
    }

    #[cfg(feature = "research")]
    pub fn encode_proto(&self, typ: &str) -> Vec<u8>{
        if typ == "roa" || typ == "iroa"{
            return prot::parsing::proto_from_roa(self);
        }
        else if typ == "mft" || typ == "imft"{
            let mft = prot::parsing::proto_from_mft(self, self);
            let mut buffer = Vec::new();
            mft.encode(&mut buffer).unwrap();
            return buffer;
        }
        else{
            panic!("Not supported {}", typ);
        }
    }

    pub fn label_tree(&mut self, obj_type: Asn1ObjType) {
        if let Some(label_obj) = label_tree(obj_type) {
            self.label_tree_rec(self.root_id, &label_obj);
        }
    }

    pub fn label_tree_rec(&mut self, id: usize, label_obj: &LabelObject) {
        // Some labels might need to be generated dynamically (adapted to the tree structure)
        // -> Call the label function if available to generate the labels for the current node dynamically
        match label_obj {
            LabelObject::Label { label, children } => self.label_children(id, label.clone(), children),
            LabelObject::Function { label_function } => {
                let (label, children) = label_function(id, self);
                self.label_children(id, label, &children)
            }
        }
    }

    fn label_children(&mut self, id: usize, label: Label, children: &Vec<LabelObject>) {
        self.tokens.get_mut(&id).unwrap().info = Some(label.clone());
        self.labels.insert(label, id);

        for i in 0..children.len() {
            if i < self.get_node(id).unwrap().children.len() {
                let child_id = self.get_node(id).unwrap().children[i];
                self.label_tree_rec(child_id.clone(), &children[i]);
            }
        }
    }

    /*
    Fix the ASN.1 sizes of the tree after a change to the content of an object.
    Necessary because if the length of a nested field changes, all parents need to be updated.
    @param mandatory_taint: If true, only tainted nodes will be adapted. If false, all nodes will be adapted.
     */
    pub fn fix_sizes(&mut self, mandatory_taint: bool) -> usize {
        if self.tokens.len() == 0{
            return 0;
        }

        let root_id = self.root_id;

        let (child_len_full, child_data_len) = self.fix_sizes_rec(&root_id, mandatory_taint);
        self.tokens
            .get_mut(&self.root_id)
            .unwrap()
            .set_length(child_data_len);
        return child_len_full;
    }

    pub fn fix_sizes_rec(&mut self, id: &usize, mandatory_taint: bool) -> (usize, usize) {
        let children = self.tokens.get_mut(id);
        if children.is_none(){
            // println!("None");
            // println!("Error: There should be children here {:?}", self.encode_b64());
            return (0, 0);
        }
        let children = children.unwrap().children.clone();

        let mut child_len = 0;
        for child in &children {
            // Only adapt tokens that are tainted (marked as needing to be adapted)
            if self.tokens.get(&child).unwrap().tainted || !mandatory_taint {
                let (child_len_full, child_data_len) = self.fix_sizes_rec(child, mandatory_taint);
                child_len += child_len_full;

                self.tokens
                    .get_mut(&child)
                    .unwrap()
                    .set_length(child_data_len);
            } else {
                let c = self.tokens.get(&child).unwrap().length;
                child_len += c
                    + self.tokens.get(&child).unwrap().visual_tag.len()
                    + encode_asn1_length(c).len();
            }
        }
        let own_len = self.tokens.get(&id).unwrap().data.len();
        let asn1_len = encode_asn1_length(own_len + child_len).len();

        let tag_len = self.tokens.get(&id).unwrap().visual_tag.len();

        let final_len = child_len + own_len + asn1_len + tag_len;

        return (final_len, child_len + own_len);
    }

    pub fn encode_node_content_by_label(&self, label: &Label) -> Vec<u8>{
        let token = self.get_node_by_label(label);
        if token.is_none(){
            return vec![];
        }

        return self.encode_node_content(token.unwrap(), true);
    }

    pub fn encode_node_content(&self, token: &Token, content: bool) -> Vec<u8> {
        let mut data = Vec::new();

        let added_len = token.visual_length as usize;

        let len_val = encode_asn1_length(added_len);

        if !content {
            data.extend_from_slice(&token.visual_tag);
            data.extend_from_slice(&len_val);
        }

        match token.tag {
            TypeTag::Sequence => {
                if !token.data.is_empty() {
                    data.extend_from_slice(&token.data);
                }
                for id in &token.children {
                    let item = self.get_node(*id).unwrap();
                    data.extend(self.encode_node(item));
                }
                return data;
            }
            TypeTag::TLV => {
                data.extend_from_slice(&token.data);
                for id in &token.children {
                    let item = self.get_node(*id).unwrap();
                    data.extend(self.encode_node(item));
                }
                return data;
            }
            TypeTag::Set => {
                for id in &token.children {
                    let item = self.get_node(*id).unwrap();
                    data.extend(self.encode_node(item));
                }
                return data;
            }
            TypeTag::OctetString => {
                if token.children.is_empty() {
                    data.extend_from_slice(&token.data);
                    return data;
                } else {
                    data.extend(self.encode_node(self.get_node(token.children[0]).unwrap()));
                }
                return data;
            }
            TypeTag::Implicit => {
                for id in &token.children {
                    let item = self.get_node(*id).unwrap();
                    data.extend(self.encode_node(item));
                }
                return data;
            }
            TypeTag::BitString => {
                if token.children.is_empty() {
                    data.extend(token.data.clone());
                    return data;
                } else {
                    data.extend(self.encode_node(self.get_node(token.children[0]).unwrap()));
                }
                return data;
            }
            TypeTag::ObjectIdentifier => {
                if token.children.is_empty() {
                    data.extend(token.data.clone());
                    return data;
                } else {
                    data.extend(self.encode_node(self.get_node(token.children[0]).unwrap()));
                }
                return data;
            }
            TypeTag::Null => {
                data.extend(token.data.clone());
                return data;
            }
            TypeTag::Cont0 => {
                if token.children.is_empty() {
                    data.extend(token.data.clone());
                    return data;
                } else {
                    data.extend(self.encode_node(self.get_node(token.children[0]).unwrap()));
                }
                return data;
            }
            TypeTag::Integer => {
                data.extend(token.data.clone());
                for id in &token.children {
                    let item = self.get_node(*id).unwrap();
                    data.extend(self.encode_node(item));
                }
                return data;
            }
            TypeTag::IA5String => {
                if token.children.is_empty() {
                    data.extend(token.data.clone());
                    return data;
                } else {
                    data.extend(self.encode_node(self.get_node(token.children[0]).unwrap()));
                }
                return data;
            }
        }
    }

    pub fn encode_node(&self, token: &Token) -> Vec<u8> {
        return self.encode_node_content(token, false);
    }

    pub fn print_id_structure_rec(&self, cur_id: usize, parents: &Vec<usize>) {
        let mut new_parents = parents.clone();
        new_parents.push(cur_id);
        for c in &self.tokens[&cur_id].children {
            self.print_id_structure_rec(*c, &new_parents);
        }
    }

    pub fn print_id_structure(&self) {
        let parents = Vec::new();
        self.print_id_structure_rec(self.root_id, &parents);
    }

    pub fn to_string(&self, node_id: usize, cur_depth: usize) -> (usize, String) {
        let space = " ".repeat(cur_depth * 2);
        let node = &self.get_node(node_id).unwrap();

        let mut c = 0;
        let mut s = String::new();

        let descr = || {
            node.info
                .as_ref()
                .map(|l| l.to_string())
                .unwrap_or_else(|| node_id.to_string())
        };

        match node.tag {
            TypeTag::Sequence => {
                if node.children.len() > 0 {
                    for item in &node.children {
                        // Recursive handling of the sequence items, which are also `GenericObject`s.
                        let res = self.to_string(*item, cur_depth + 1);
                        c += res.0;
                        s += &res.1;
                    }
                } else {
                    s += &format!("{} [{}] \n", space, descr());
                    c += 1;
                }
                return (c, s);
            }
            TypeTag::TLV => {
                if node.children.len() > 0 {
                    for item in &node.children {
                        // Recursive handling of the sequence items, which are also `GenericObject`s.
                        let res = self.to_string(*item, cur_depth + 1);
                        c += res.0;
                        s += &res.1;
                    }
                    return (c, s);
                }
                
                let typ = node.tag;
                let s = format!("{} [{}] Typ{} {:?}\n", space, descr(), format!("{:?}", node.tag), node.data);
                return (1, s);
            }
            TypeTag::Set => {
                for item in &node.children {
                    // Recursive handling of the sequence items, which are also `GenericObject`s.
                    let res = self.to_string(*item, cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                }
                return (c, s);
            }
            TypeTag::OctetString => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ4 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::Implicit => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ Imp {:?}\n", space, node_id, node.data);
                    return (1, s);
                } else {
                    for item in &node.children {
                        // Recursive handling of the sequence items, which are also `GenericObject`s.
                        let res = self.to_string(*item, cur_depth + 1);
                        c += res.0;
                        s += &res.1;
                    }
                    return (c, s);
                }
            }
            TypeTag::BitString => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ3 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::ObjectIdentifier => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ6 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::Null => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ5 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::Cont0 => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ128 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::Integer => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ2 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s);
                }
            }
            TypeTag::IA5String => {
                if node.children.is_empty() {
                    s += &format!("{} [{}] Typ22 {:?}\n", space, descr(), node.data);
                    return (1, s);
                } else {
                    let res = self.to_string(node.children[0], cur_depth + 1);
                    c += res.0;
                    s += &res.1;
                    return (c, s); 
                }
            }
        }
    }

    /// Build a JSON representation of the subtree rooted at `node_id`.
    ///
    /// Every node becomes an object carrying the name of the field (its label, or the node id if
    /// the node carries no label), the node id and, for content nodes, the pretty printed content.
    /// The tag byte and the hex encoded content are stored as well, so that a tree written with
    /// this function can be read back in with [`Tree::from_json`].
    pub fn to_json(&self, node_id: usize) -> JsonValue {
        let node = match self.get_node(node_id) {
            Some(node) => node,
            None => return JsonValue::Null,
        };

        let name = node
            .info
            .clone()
            .map(|l| format!("{}.{}", l.name.short_label(), l.index))
            .unwrap_or_else(|| node_id.to_string());

        let mut obj = serde_json::Map::new();
        obj.insert("name".to_string(), json!(name));
        obj.insert("id".to_string(), json!(node.id));
        obj.insert("tag".to_string(), json!(node.tag_u));
        obj.insert("type".to_string(), json!(format!("{:?}", node.tag)));

        if let Some(label) = &node.info {
            if let Ok(label) = serde_json::to_value(label) {
                obj.insert("label".to_string(), label);
            }
        }

        // Nodes with children hold their value in the children, only leaf content nodes carry
        // content of their own.
        if node.tag.is_content() && node.children.is_empty() {
            let (_, _, _, con_val) = node.to_string_pretty();
            obj.insert("content".to_string(), json!(con_val.1));
            obj.insert("content_human".to_string(), json!(con_val.2));
            obj.insert("data".to_string(), json!(hex::encode(&node.data)));
        }

        if !node.children.is_empty() {
            let children: Vec<JsonValue> = node.children.iter().map(|c| self.to_json(*c)).collect();
            obj.insert("children".to_string(), json!(children));
        }

        JsonValue::Object(obj)
    }

    /// Serialize the whole tree into a pretty printed JSON string.
    // pub fn to_json_string(&self) -> String {
    //     serde_json::to_string_pretty(&self.to_json(self.root_id)).unwrap_or_default()
    // }

    // /// Read an object back from the JSON produced by [`Tree::to_json`].
    // pub fn from_json(json: &str) -> Result<Tree, String> {
    //     let value: JsonValue = serde_json::from_str(json).map_err(|e| format!("Invalid JSON: {}", e))?;
    //     Tree::from_json_value(&value)
    // }

    // /// Read an object back from an already parsed JSON value, see [`Tree::from_json`].
    // pub fn from_json_value(value: &JsonValue) -> Result<Tree, String> {
    //     let mut tree = Tree::new();
    //     let root_id = tree.node_from_json(value, None)?;

    //     tree.root_id = root_id;
    //     tree.cur_index = tree.tokens.keys().max().cloned().unwrap_or(0);
    //     // The lengths are not part of the JSON, they are recomputed from the content instead.
    //     tree.fix_sizes(false);

    //     Ok(tree)
    // }

    /// Restore a single node and, recursively, all its children.
    fn node_from_json(&mut self, value: &JsonValue, parent: Option<usize>) -> Result<usize, String> {
        let obj = value
            .as_object()
            .ok_or_else(|| "Expected a JSON object for every node".to_string())?;

        let id = obj
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "Node is missing the field `id`".to_string())? as usize;

        let tag = obj
            .get("tag")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("Node {} is missing the field `tag`", id))? as u8;

        if self.tokens.contains_key(&id) {
            return Err(format!("Duplicate node id {}", id));
        }

        let data = match obj.get("data").and_then(|v| v.as_str()) {
            Some(data) => {
                hex::decode(data).map_err(|e| format!("Node {} has invalid content: {}", id, e))?
            }
            None => Vec::new(),
        };

        // The root is its own parent, just like in a freshly parsed tree.
        let parent = parent.unwrap_or(id);

        let mut token = Token::new(TypeTag::from_type_id(tag), data.len(), data, parent, id, tag);
        token.visual_tag = vec![tag];

        if let Some(label) = obj.get("label").filter(|l| !l.is_null()) {
            let label: Label = serde_json::from_value(label.clone())
                .map_err(|e| format!("Node {} has an invalid label: {}", id, e))?;
            self.labels.insert(label.clone(), id);
            token.info = Some(label);
        }

        self.tokens.insert(id, token);

        if let Some(children) = obj.get("children").and_then(|v| v.as_array()) {
            let mut child_ids = Vec::with_capacity(children.len());
            for child in children {
                child_ids.push(self.node_from_json(child, Some(id))?);
            }
            self.tokens.get_mut(&id).unwrap().children = child_ids;
        }

        Ok(id)
    }

    pub fn get_node_by_label(&self, label: &Label) -> Option<&Token> {
        self.labels.get(label).and_then(|&id| self.get_node(id))
    }

    pub fn get_nodes_by_label_name(&self, _label_name: LabelName) -> Vec<&Token> {
        // TODO slice?
        todo!()
    }

    pub fn get_node_by_label_mut(&mut self, label: &Label) -> Option<&mut Token> {
        let &id = self.labels.get(label)?;
        self.get_node_mut(id)
    }

    pub fn get_nodes_by_label_name_mut(&mut self, _label_name: LabelName) -> Option<&mut Token> {
        todo!()
    }

    fn get_id_by_path_rec(&self, node: &Token, path: &[Label]) -> Option<usize> {
        if path.is_empty() {
            return Some(node.id);
        }
        for id in &node.children {
            let child_node = self.get_node(*id).unwrap();
            if child_node.info == Some(path[0].clone()) {
                return self.get_id_by_path_rec(child_node, &path[1..]);
            }
        }
        None
    }

    pub fn get_id_by_path(&self, path: &[Label]) -> Option<usize> {
        match path.len() {
            0 => None,
            1 => (path[0] == SignedObjectContentInfo.into()).then_some(self.root_id),
            _ => self.get_id_by_path_rec(self.get_root(), &path[1..]),
        }
    }

    pub fn set_data(&mut self, path: &[Label], data: &Vec<u8>, tag_type: TypeTag, manipulated: bool) {
        let id = self.get_id_by_path(path).unwrap();
        let node = self.get_node_mut(id).unwrap();
        node.data = data.to_vec();
        node.length = data.len();
        node.visual_length = data.len();
        node.tag = tag_type.clone();
        node.tainted = true;
        
        node.manipulated = manipulated;
        node.visual_tag = [tag_type.to_type_id()].to_vec();
        self.taint_parents(id);
    }

    pub fn get_data_by_label(&self, label: &Label) -> Option<Vec<u8>> {
        let id = self.labels.get(label);
        match id {
            Some(id) => Some(self.encode_node(self.get_node(*id).unwrap())),
            None => None,
        }
    }

    pub fn get_data_by_id(&self, id: usize) -> Option<Vec<u8>> {
        let t = self.get_node(id)?;
        Some(self.encode_node(t))
    }

    pub fn get_raw_by_label(&self, label: &Label) -> Option<Vec<u8>> {
        let id = self.labels.get(label)?;
        Some(self.get_node(*id).unwrap().data.clone())
    }

    // Warning!! Setting data to a label removes the children of the node
    pub fn set_data_by_label(
        &mut self,
        label: &Label,
        data: Vec<u8>,
        self_taint: bool,
        manipulated: bool,
    ) -> bool {
        let id = self.labels.get(label);
        if id.is_some() {
            let id = id.unwrap();
            self.tokens.get_mut(id).unwrap().length = data.len();
            self.tokens.get_mut(id).unwrap().visual_length = data.len();

            self.tokens.get_mut(id).unwrap().data = data;

            if self.tokens.get_mut(id).unwrap().children.len() > 0 {
                self.get_offspring_ids(*id).iter().for_each(|x| {
                    self.tokens.remove(x);
                });
                self.tokens.get_mut(id).unwrap().children = Vec::new();
            }

            // If the node is tainted, it will get its size fixed. If you manually change it choose yes
            //     If object generation inserts a manipulated field you will usually choose false
            if self_taint {
                self.tokens.get_mut(id).unwrap().tainted = true;
            }
            if manipulated {
                self.tokens.get_mut(id).unwrap().manipulated = true;
            }

            self.taint_parents(*id);
            return true;
        }
        return false;
    }

    pub fn set_element_by_label(
        &mut self,
        label: &Label,
        element: Element,
        self_taint: bool,
        manipulated: bool,
    ) -> bool {
        let id = self.labels.get(label);
        if id.is_some() {
            let id = *id.unwrap();

            // First: Remove all children of the node (They are not needed anymore)
            if self.tokens.get_mut(&id).unwrap().children.len() > 0 {
                self.get_offspring_ids(id).iter().for_each(|x| {
                    self.tokens.remove(x);
                });
            }

            let new_root = self.tokens.keys().max().unwrap_or(&0) + 1; // Insert new tokens behind existing tokens

            // Concept: Turn the new element structure into tree (token ids chosen so they don't collide with existing tree), then add the new tokens into this existing tree.
            // To add, the interface token, i.e. the token that's added to the existing tree to connect to new tree needs to have the correct id (the id of the token its replacing).
            let tree = Tree::generate_tree_index(element, None, new_root);

            for token in tree.tokens.values() {
                if token.id == new_root {
                    continue;
                }

                let mut new_token = token.clone();
                if new_token.parent == new_root {
                    new_token.parent = id;
                }
                if let Some(label) = new_token.info.clone() {
                    self.labels.insert(label, new_token.id);
                }
                self.tokens.insert(new_token.id, new_token);
            }

            let mut replacing_token = tree.tokens[&new_root].clone();
            replacing_token.id = id;
            replacing_token.parent = self.tokens[&id].parent;
            replacing_token.manipulated = manipulated;
            replacing_token.tainted = self_taint;
            self.tokens.insert(id, replacing_token);

            self.taint_parents(id);
            return true;
        }
        return false;
    }

    pub fn set_visual_length_by_label(&mut self, label: &Label, length: usize) -> bool {
        let id = self.labels.get(label);
        if id.is_some() {
            let id = id.unwrap();
            self.tokens.get_mut(id).unwrap().visual_length = length;
            self.tokens.get_mut(id).unwrap().manipulated_length = true;
            self.tokens.get_mut(id).unwrap().manipulated = true;
            return true;
        }
        return false;
    }

    fn print_token(&self, t: &Token, recursion: usize) {
        let children = &t.children;
        let output: String = "\t".repeat(recursion);
        println!(
            "{} {} {:?} {} {} {} {} {:?}",
            output, t.id, t.info, t.length, t.visual_length, t.tainted, t.manipulated, t.data
        );
        for c in children {
            if let Some(node) = self.get_node(*c) {
                self.print_token(&node, recursion + 1);
            }
        }
    }
    pub fn print_tree(&self) {
        let root = self.get_root();
        self.print_token(root, 0);
    }

    pub fn get_header_len(&self, n: &Token) -> usize {
        let data_len = n.length;
        let pid = n.parent;
        let pn = self.get_node(pid).unwrap();
        let pdata_len = pn.length;
        return pdata_len - data_len;
    }

    pub fn fix_octetstrings(&mut self, typ: Asn1ObjType) {
        use {Asn1ObjType::*, SObjType::*};
        match typ {
            SignedObj(Roa) => {
                let paths = ROAPaths::init();
                for p in [
                    paths.cert_paths.ski,
                    paths.sig_inf_paths.msg_dgst,
                    paths.sig_inf_paths.signature,
                ] {
                    let id = self.get_id_by_path(&p);
                    if id.is_none() {
                        continue;
                    }
                    let id = id.unwrap();
                    let n = self.get_node(id).unwrap();
                    let data = self.encode_node_content(n, true);
                    self.deep_delete_children(id);
                    self.set_data(&p, &data, TypeTag::OctetString, false);
                }
            }
            Cert => {
                let paths = CertificatePaths::init_cert();
                for p in [paths.ski] {
                    let id = self.get_id_by_path(&p).unwrap();
                    let n = self.get_node(id).unwrap();
                    let data = self.encode_node_content(n, true);
                    self.deep_delete_children(id);
                    self.set_data(&p, &data, TypeTag::OctetString, false);
                }
            }
            Crl => {}
            SignedObj(Mft) => {
                let paths = MFTPaths::init();
                for p in [
                    paths.cert_paths.ski,
                    paths.sig_inf_paths.msg_dgst,
                    paths.sig_inf_paths.signature,
                ] {
                    let id = self.get_id_by_path(&p).unwrap();
                    let n = self.get_node(id).unwrap();
                    let data = self.encode_node_content(n, true);
                    self.deep_delete_children(id);
                    self.set_data(&p, &data, TypeTag::OctetString, false);
                }
            }
            _ => {}
        }
    }
}

impl fmt::Debug for Tree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_string(self.root_id, 0).1)
    }
}

pub fn encode_oid(oid_str: &str) -> Result<Vec<u8>, &'static str> {
    return Ok(encode_oid_from_string(oid_str));
}

/*
OIDs are not encoded by simply encoding each . separated component as a byte.
This function implements the OID encoding logic
*/
pub fn encode_oid_from_string(oid_str: &str) -> Vec<u8> {
    let oid: Vec<u32> = oid_str
        .split('.')
        .map(|s| s.parse::<u32>().expect("Invalid OID component"))
        .collect();

    let mut encoded = Vec::new();

    // First two components are combined as 40 * X + Y
    encoded.push(40 * oid[0] as u8 + oid[1] as u8);

    for &component in &oid[2..] {
        if component < 128 {
            encoded.push(component as u8);
        } else {
            let mut stack = Vec::new();
            let mut value = component;

            while value > 0 {
                stack.push((value & 0x7F) as u8);
                value >>= 7;
            }

            while let Some(byte) = stack.pop() {
                if stack.is_empty() {
                    encoded.push(byte);
                } else {
                    encoded.push(byte | 0x80);
                }
            }
        }
    }

    encoded
}

pub fn decode_oid_to_string(encoded: &[u8]) -> String {
    if encoded.is_empty() {
        return String::new();
    }
    let arcs = match decode_subidentifiers(encoded) {
        Some(arcs) if !arcs.is_empty() => arcs,
        // Malformed: show raw bytes in a form the editor can write back unchanged
        _ => return format!("0x{}", hex::encode(encoded)),
    };

    // The first subidentifier combines the first two arcs as 40 * X + Y (X <= 2)
    let first = arcs[0];
    let (x, y) = if first < 40 { (0, first) } else if first < 80 { (1, first - 40) } else { (2, first - 80) };
    let mut oid = vec![x, y];
    oid.extend_from_slice(&arcs[1..]);

    oid.into_iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// Converts a binary value
// fn int_to_hex(v: u8) -> u8 {
//     let hex_integer: u8 = u8::from_str_radix(&v.to_string(), 16).unwrap();
//     hex_integer
// }

fn vec_to_bin(bitstring: &Vec<u8>) -> String {
    // First byte is the number of unused bits in the last byte
    let unused = bitstring[0] as usize;
    let bits = bitstring[1..]
        .iter()
        .map(|byte| format!("{:08b}", byte))
        .collect::<String>();
    if unused > 7 || unused > bits.len() {
        // Malformed unused-bits count: keep the bytes intact
        return format!("0x{}", hex::encode(bitstring));
    }
    bits[..bits.len() - unused].to_string()
}

pub fn rpki_oid_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        // --- RFC 6482 (ROA) ---
        ("1.2.840.113549.1.9.16.1.24", "RouteOriginAuthorization"),
        ("1.2.840.113549.1.9.16.1.44", "iRouteOriginAuthorization"),


        // --- RFC 6486 (Manifest) ---
        ("1.2.840.113549.1.9.16.1.26", "RpkiManifest"),
        ("1.2.840.113549.1.9.16.1.46", "iRpkiManifest"),


        // --- RFC 6488 (Ghostbusters) ---
        ("1.2.840.113549.1.9.16.1.35", "RpkiGhostbus"),
        ("1.2.840.113549.1.9.16.1.49", "id-ct-ASPA"),

        // --- RFC 6487 / RFC 3779 Extensions ---
        ("1.3.6.1.5.5.7.1.7", "id-pe-ipAddrBlocks"),
        ("1.3.6.1.5.5.7.1.8", "id-pe-autonomousSysIds"),
        ("1.3.6.1.5.5.7.3.30", "id-kp-bgpsec-router"),
        ("1.3.6.1.5.5.7.14.2", "certificatePolicy"),
        ("1.3.6.1.5.5.7.14.3", "id-pe-autonomousSysIds"),
        ("1.3.6.1.5.5.7.14.4", "id-pe-routerIdentifier"),

        // --- Algorithms (RSA, ECDSA) ---
        ("1.2.840.113549.1.1.1", "rsaEncryption"),
        ("1.2.840.113549.1.1.11", "sha256WithRSAEncryption"),
        ("1.2.840.113549.1.1.12", "sha384WithRSAEncryption"),
        ("1.2.840.113549.1.1.13", "sha512WithRSAEncryption"),
        ("1.2.840.10045.2.1", "ecPublicKey"),
        ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256"),
        ("1.3.132.0.34", "secp384r1"),
        ("2.16.840.1.101.3.4.2.1", "SHA256"),


        // --- CMS / SignedData (RFC 6488 wrapper) ---
        ("1.2.840.113549.1.7.2", "signedData"),
        ("2.5.4.3", "commonName"),
        ("2.5.4.5", "serialNumber"),
        ("2.5.4.6", "countryName"),
        ("2.5.4.10", "organizationName"),
        ("2.5.4.11", "organizationalUnitName"),
        ("1.3.6.1.5.5.7.48.5",  "id-ad-caRepository"),
        ("1.3.6.1.5.5.7.48.10", "id-ad-rpkiManifest"),
        ("1.3.6.1.5.5.7.48.11", "id-ad-signedObject"),
        ("1.3.6.1.5.5.7.48.13", "id-ad-rpkiNotify"),
        ("1.3.6.1.5.5.7.48.2",  "id-ad-caIssuers"),
        ("1.3.6.1.5.5.7.48.1",  "id-ad-ocsp"),

        ("2.5.29.14",  "SubjectKeyIdentifierExtension"),
        ("2.5.29.15",  "keyUsage"),
        ("2.5.29.35",  "AuthorityKeyIdentifier"),
        ("2.5.29.31",  "CRLDistributionPoints"),
        ("1.3.6.1.5.5.7.1.1", "AuthorityInfoAccess"),
        ("2.5.29.32",  "certificatePolicies"),
        ("1.3.6.1.5.5.7.1.11", "SubjectInfoAccess"),
        ("1.2.840.113549.1.9.3", "contentType"),
        ("1.2.840.113549.1.9.4", "messageDigest"),
        ("1.2.840.113549.1.9.5", "signingTime"),
        ("1.3.6.1.5.5.7.2.1", "PKIX CPS pointer qualifier"),
    ])
}

#[cfg(test)]
mod test {
    use crate::labels::LabelName;
    use crate::rpki::rpki::ObjectType;
    // use crate::tree_parser::int_to_hex;
    use base64::Engine;

    // #[test]
    // fn test_int_to_hex() {
    //     for i in 0..20 {
    //         println!("{} {0:x}", int_to_hex(i));
    //     }
    // }

    const CERT_B64: &str = "MIIGajCCBVKgAwIBAgIUAQ0Mn0MoWEm/N8RwcTfl5ngiCgAwDQYJKoZIhvcNAQELBQAwLzE\
        tMCsGA1UEAxMkNWU0YTIzZWEtZTgwYS00MDNlLWIwOGMtMjE3MWRhMjE1N2QzMB4XDTI1MDUwNTAwNDUzNVoXDTI3MD\
        gwODAwNDUzNVowLzEtMCsGA1UEAxMkMDM1NzI3MmMtYTc5YS00NWJmLTk1ODYtOTJkZDQ5ZWYzMjIzMIIBIjANBgkqh\
        kiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmh7Vt6pWeKj3En/dL2k3uuyQA+/x7dHIQb/K9DpSU6ROR4xRB13okYgkEUOA\
        z9sv5BS8TUVR09S+qg6K/br6aUuS+7WrZzqfjRDRjf6G0lxZryi/JO2v7cNmG+uqX34dOpCuVJP8fdcq1bkWl2bArVN\
        Cb6Mcdm0Z0SEM0HzqmaburgVtdD+OKohl6vdRvaTDSGj1WBLUdt4iuHG98ia0lBR9QPwefRbBfdlNpaOassJ/oG0VMz\
        Ik4QJKgoRjyjeBxS9g92rbWGUbCqQNGQNSOJXCtEDhN9HurNRFyZqhawrfOJ1CPMBcFRQ+Ou6jHCMsIuGcmIfaedEa4\
        KGK7l6dewIDAQABo4IDfDCCA3gwHQYDVR0OBBYEFHx695x633xL6M6oVG3zqmYgNdo6MIIBfQYIKwYBBQUHAQsEggFv\
        MIIBazCBhAYIKwYBBQUHMAWGeHJzeW5jOi8vcnBraS5hcmluLm5ldC9yZXBvc2l0b3J5L2FyaW4tcnBraS10YS81ZTR\
        hMjNlYS1lODBhLTQwM2UtYjA4Yy0yMTcxZGEyMTU3ZDMvMDM1NzI3MmMtYTc5YS00NWJmLTk1ODYtOTJkZDQ5ZWYzMj\
        IzLzCBrQYIKwYBBQUHMAqGgaByc3luYzovL3Jwa2kuYXJpbi5uZXQvcmVwb3NpdG9yeS9hcmluLXJwa2ktdGEvNWU0Y\
        TIzZWEtZTgwYS00MDNlLWIwOGMtMjE3MWRhMjE1N2QzLzAzNTcyNzJjLWE3OWEtNDViZi05NTg2LTkyZGQ0OWVmMzIy\
        My8wMzU3MjcyYy1hNzlhLTQ1YmYtOTU4Ni05MmRkNDllZjMyMjMubWZ0MDIGCCsGAQUFBzANhiZodHRwczovL3JyZHA\
        uYXJpbi5uZXQvbm90aWZpY2F0aW9uLnhtbDAPBgNVHRMBAf8EBTADAQH/MIGPBgNVHR8EgYcwgYQwgYGgf6B9hntyc3\
        luYzovL3Jwa2kuYXJpbi5uZXQvcmVwb3NpdG9yeS9hcmluLXJwa2ktdGEvNWU0YTIzZWEtZTgwYS00MDNlLWIwOGMtM\
        jE3MWRhMjE1N2QzLzVlNGEyM2VhLWU4MGEtNDAzZS1iMDhjLTIxNzFkYTIxNTdkMy5jcmwwHwYDVR0jBBgwFoAUYkd+\
        H9nlJdDXortj2RThTuRUo2QwDgYDVR0PAQH/BAQDAgEGMHIGCCsGAQUFBwEBBGYwZDBiBggrBgEFBQcwAoZWcnN5bmM\
        6Ly9ycGtpLmFyaW4ubmV0L3JlcG9zaXRvcnkvYXJpbi1ycGtpLXRhLzVlNGEyM2VhLWU4MGEtNDAzZS1iMDhjLTIxNz\
        FkYTIxNTdkMy5jZXIwIQYIKwYBBQUHAQcBAf8EEjAQMAYEAgABBQAwBgQCAAIFADAVBggrBgEFBQcBCAEB/wQGMASgA\
        gUAMFQGA1UdIAEB/wRKMEgwRgYIKwYBBQUHDgIwOjA4BggrBgEFBQcCARYsaHR0cHM6Ly93d3cuYXJpbi5uZXQvcmVz\
        b3VyY2VzL3Jwa2kvY3BzLmh0bWwwDQYJKoZIhvcNAQELBQADggEBACH1ZBP89iD2uHgF+dBwRb/FEfmftxpNzapuQ8n\
        mZePK592SjiFxMdsLMxcQULU1b0e9o5uSXCriyAf4MwfJtlu++cTx4jlTC3vheGkWqeulHMPTrcgQ/2zKphcTtHpEob\
        9SKmjFfiwjUc7Gv337C/kWRk3s5TwEy1WoLGaGv8j8LPJ5Jocxz832rHsVDclI9qgujdp/mFnGTKoY0GvM8cERXSW18\
        IK2GPZotfxp7WpIst6toC+2pWaGLZWM0hTCSf/FZ2Uthc883xIqqyMb0ttxXaXqFRVdpKV9mJSGWWmgPAsK2tRCXz6e\
        QjpYtwrJ4ql4WlT46LjCPq3drhPJDr4=";

    const ROA_B64: &str = "MIIGdQYJKoZIhvcNAQcCoIIGZjCCBmICAQMxDTALBglghkgBZQMEAgEwKAYLKoZIhvcNAQk\
        QARigGQQXMBUCASIwEDAOBAIAATAIMAYDBAAKAAGgggR0MIIEcDCCA1igAwIBAgIBATANBgkqhkiG9w0BAQsFADAzMT\
        EwLwYDVQQDEyhiNzY3NDJlMDlkY2NmMGRkNjBmYTczZTc1NmM5ZmY1MjQ2ZDUzNTA0MB4XDTI2MDQxODIwMTY0MVoXD\
        TI2MDcxODIwMTY0MVowMzExMC8GA1UEAxMoMWFkNDAyYTlkZTAwZDJlNTQyMDczYjhkMzRkNzVjN2IzYWIwOWI5MzCC\
        ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMzLXCc9XjL70arBBZUwaRKxhEgK31zDuCk+esPOkrFGFgos4Lh\
        wWMoar80JXZi6GInjiNICrOwMPbh9RIry/h4rm7g/M5Xm4/93GxNsQwVI5YNoUKkGZGKo5YLTb8ocv5TF66SQQtN60P\
        HCZh+MrOoqgepm7uiEMu7ohcW/F1wCqY/x0/lkY5PC9fRcmeqNIZcqnGTiBAvGrrCAKn5AtuOKMH/Fs3L8nHVDfhZ1u\
        7Ta63qV+TEsaDp9VG3gZE7+ItfVgiAy8d0FH42JwzWFI1m/ut8G8bLZCbhNkWHbU4D2paroHQzxtRi21/n3m2cj2pjt\
        77yi3fb+y0FlxLle/6cCAwEAAaOCAY0wggGJMB0GA1UdDgQWBBQa1AKp3gDS5UIHO40011x7OrCbkzAfBgNVHSMEGDA\
        WgBS3Z0Lgnczw3WD6c+dWyf9SRtU1BDAOBgNVHQ8BAf8EBAMCB4AwYAYDVR0fBFkwVzBVoFOgUYZPcnN5bmM6Ly9teS\
        5zZXJ2ZXIuY29tL2RhdGEvcmVwby90YS9iNzY3NDJlMDlkY2NmMGRkNjBmYTczZTc1NmM5ZmY1MjQ2ZDUzNTA0LmNyb\
        DBFBggrBgEFBQcBAQQ5MDcwNQYIKwYBBQUHMAKGKXJzeW5jOi8vbXkuc2VydmVyLmNvbS9kYXRhL3JlcG8vdGEvdGEu\
        Y2VyMEsGCCsGAQUFBwELBD8wPTA7BggrBgEFBQcwC4YvcnN5bmM6Ly9teS5zZXJ2ZXIuY29tL2RhdGEvcmVwby90YS9\
        qNWRGY1VPRy5yb2EwGAYDVR0gAQH/BA4wDDAKBggrBgEFBQcOAjAnBggrBgEFBQcBBwEB/wQYMBYwCQQCAAEwAwMBAD\
        AJBAIAAjADAwEAMA0GCSqGSIb3DQEBCwUAA4IBAQCZKSh2LBC3dWy6LYokRIoe5a2ztWpUTc63hglGI+LcWY+w8GLKU\
        BPBd62ctytsaJkk38a3ZbTJgaosCeKr6vT8C5QBS3UhZlrE8EK7e/ycciIP+fTMhvUrpRbW1gowNfCNGZkSrGGiVuGe\
        s2tLmrgRrhV4WmAE5ZGAJAGh8UDO+gh7KC3bWsF3rHC/Npmfim6ttVuYJuVDagFmm5NG+oxGvFHJWBynWKlfKr5zRV5\
        /SWF9p4zSUTGbTf0ewz1oEruQJCjeqnDHYOalfZRKYt/aQRcrHG+oUqKlA0/Ylu/mZdBv9c6XnJ3Wh96XAvrE63a5/N\
        l8gr8cI9vNRfoA8gXuMYIBqjCCAaYCAQOAFBrUAqneANLlQgc7jTTXXHs6sJuTMAsGCWCGSAFlAwQCAaBrMBoGCSqGS\
        Ib3DQEJAzENBgsqhkiG9w0BCRABGDAcBgkqhkiG9w0BCQUxDxcNMjYwNDE5MjAxNjQxWjAvBgkqhkiG9w0BCQQxIgQg\
        N21g1gToI90ZSLxBjbP6I89mbT8weANnOYaWkzFs1ygwDQYJKoZIhvcNAQELBQAEggEAjT/75EaTFqc1zMJMZn4860H\
        99vQt/u2qmhQGlaXe2WdngNlUe7BWTzhvj0XHMExMW0ZD81duIZhuiB5vDIeGmP4XLE4vPA+Rf/i5z7Y03sn4yhlGiw\
        hvBENxKCFgQMCzAWvvjvFjRObFBA5ZFpRw1v/73CkVNiCZSYobNcogmB2JRm6sJWsw77ks/HMZYyvWnCT+uEhq3RyMi\
        vQaw3sgGm12KLkKxQJmivDHH1pzBVGaU77zwGUNb8ziiYb3XDvzURVlv5r+8GIWv+kADzG80JEjidwJoKPYkcLnRUci\
        AxildEsIELxwnjDClEdkjn2tPdzQSC0Y9MO1MtoM1AP3nA==";

    fn decode_and_print(encoded: &str, object_type: ObjectType) {
        let content = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let parsed = crate::rpki::rpki::RpkiObject::parse_as(&content, object_type).unwrap();

        let mut ids: Vec<_> = parsed.content.tokens.keys().collect();
        ids.sort();
        for i in ids {
            let node = &parsed.content.tokens[i];
            println!("{i} {:?} {}", &node, String::from_utf8_lossy(node.data.as_slice()));
        }

        println!("{:?}", &parsed.content.labels);
    }

    #[test]
    fn test_tree_cert() {
        let encoded = CERT_B64;

        decode_and_print(encoded, ObjectType::CERTCA);
    }

    fn sia_method(encoded: &str, object_type: ObjectType, label: LabelName) -> serde_json::Value {
        let content = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let parsed = crate::rpki::rpki::RpkiObject::parse_as(&content, object_type).unwrap();
        let node = parsed.content.get_node_by_label(&label.into()).unwrap();
        parsed.content.to_json(node.id)
    }

    #[test]
    fn test_sia_notification_oid() {
        let method = sia_method(
            CERT_B64,
            ObjectType::CERTCA,
            LabelName::CertExtSiaNotificationOid,
        );
        assert_eq!(method["content"], "id-ad-rpkiNotify (1.3.6.1.5.5.7.48.13)");
        assert_eq!(method["content_human"], "1.3.6.1.5.5.7.48.13");
    }

    #[test]
    fn test_sia_signed_object_oid() {
        let method = sia_method(
            ROA_B64,
            ObjectType::ROA,
            LabelName::CertExtSiaSignedObjectOid,
        );
        assert_eq!(
            method["content"],
            "id-ad-signedObject (1.3.6.1.5.5.7.48.11)"
        );
        assert_eq!(method["content_human"], "1.3.6.1.5.5.7.48.11");
    }

    fn serde_roundtrip(encoded: &str, object_type: ObjectType) {
        let content = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
        let parsed = crate::rpki::rpki::RpkiObject::parse_as(&content, object_type).unwrap();
        assert!(!parsed.content.labels.is_empty());

        let json = serde_json::to_string(&parsed.content).expect("labelled tree must serialize");
        let restored: crate::tree_parser::Tree = serde_json::from_str(&json).unwrap();

        assert!(restored == parsed.content);
        assert_eq!(restored.encode(), parsed.content.encode());
    }

    #[test]
    fn test_serde_roundtrip_cert() {
        serde_roundtrip(CERT_B64, ObjectType::CERTCA);
    }

    #[test]
    fn test_serde_roundtrip_roa() {
        serde_roundtrip(ROA_B64, ObjectType::ROA);
    }

    #[test]
    fn test_serde_legacy_empty_labels() {
        let tree = crate::tree_parser::Tree::new();
        let mut v: serde_json::Value = serde_json::to_value(&tree).unwrap();
        v["labels"] = serde_json::json!({});
        let restored: crate::tree_parser::Tree = serde_json::from_value(v).unwrap();
        assert!(restored.labels.is_empty());
    }

    fn json_roundtrip(encoded: &str, object_type: ObjectType) {
        let content = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let parsed = crate::rpki::rpki::RpkiObject::parse_as(&content, object_type).unwrap();

        let json = parsed.content.to_json_string();
        let restored = crate::tree_parser::Tree::from_json(&json).unwrap();

        assert_eq!(restored.root_id, parsed.content.root_id);
        assert_eq!(restored.tokens.len(), parsed.content.tokens.len());
        assert_eq!(restored.labels, parsed.content.labels);
        // The restored tree has to encode back to the very same bytes.
        assert_eq!(restored.encode(), parsed.content.encode());
        assert_eq!(restored.to_json_string(), json);
    }

    #[test]
    fn test_json_roundtrip_cert() {
        json_roundtrip(CERT_B64, ObjectType::CERTCA);
    }

    #[test]
    fn test_json_roundtrip_roa() {
        json_roundtrip(ROA_B64, ObjectType::ROA);
    }

    #[test]
    fn test_tree_roa() {
        let encoded = ROA_B64;

        decode_and_print(encoded, ObjectType::ROA);
    }
}
 
#[cfg(test)]
mod time_display_tests {
    use super::{Token, TypeTag};

    fn tok() -> Token {
        Token::new(TypeTag::OctetString, 0, vec![], 0, 0, 0x17)
    }

    #[test]
    fn utc_time_uses_rfc5280_century() {
        assert_eq!(tok().format_timestamp("990101000000Z").unwrap(), "1999-01-01 00:00:00 UTC");
        assert_eq!(tok().format_timestamp("500101000000Z").unwrap(), "1950-01-01 00:00:00 UTC");
        assert_eq!(tok().format_timestamp("490101000000Z").unwrap(), "2049-01-01 00:00:00 UTC");
    }

    #[test]
    fn generalized_time_keeps_full_year() {
        assert_eq!(tok().format_timestamp("19850130112143Z").unwrap(), "1985-01-30 11:21:43 UTC");
        assert_eq!(tok().format_timestamp("21250130112143Z").unwrap(), "2125-01-30 11:21:43 UTC");
    }

    #[test]
    fn iso_time_display() {
        assert_eq!(Token::format_iso_time("20250130112143Z").unwrap(), "2025-01-30 11:21:43 UTC");
        assert_eq!(Token::format_iso_time("2025-01-30T13:21:43+02:00").unwrap(), "2025-01-30 11:21:43 UTC");
    }
}
