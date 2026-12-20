//! Mac-Hardware-Info activation code parsing and mapping to `HardwareIdentity`
//! (`docs/plans/self-registration.md` §3.5, WP4).
//!
//! Pure data code: no I/O, no network, no logging, no `unsafe`. The input is
//! a "hardware code" as produced by OpenBubbles' Mac-Hardware-Info helper (an
//! Apple hardware identity snapshot). Its plain form is
//!
//! ```text
//! "OABS" | flag: u8 | protobuf(HwInfo)
//! ```
//!
//! where `HwInfo` is a protobuf message whose outer fields 1–6 are software
//! identity and whose inner message (`InnerHwInfo`, outer field 4) carries the
//! 14 `HardwareConfig` fields. The magic `OABS` and the "Copy Activation Code"
//! label are in the app's Flutter layer (`libapp.so` string table).
//!
//! # Schema provenance
//!
//! The `openbubbles-app` source (`mac_hw_info.proto` / `mac_hw_info.pb.swift`)
//! is not on this machine (CLAUDE.md, 2026-12-10), so the field numbers and
//! wire types below were recovered from the pinned release binary
//! `/usr/lib/openbubbles-app/lib/librust_lib_bluebubbles.so`
//! (openbubbles-app-bin 1.15.0+205-1, SHA-256
//! `ce260415598b78c0810ae6b917145fbca804f6f19385ca9d34d55921d38210cf`):
//!
//! * Outer `HwInfo`: decoded by `prost::message::Message::decode::<HwInfo>` at
//!   0xec40a0. Jump table 0x1cf44c maps field 1–6 to: 1 bytes
//!   (`aoskit_version`), 2 bytes (`version`), 3 varint (`protocol_version`),
//!   4 message (`inner`), 5 bytes (`device_id`), 6 bytes (`icloud_ua`). Names
//!   from the serde field-name table at 0x1d0118
//!   (`HwInfoaoskit_versiondevice_idicloud_uaversion`). The field-to-name
//!   pairing is pinned by the error messages: the decode arm for each field
//!   names it next to the message name.
//! * `InnerHwInfo`: `<InnerHwInfo as prost::message::Message>::encode_raw` at
//!   0xed84c0 emits tags 0x0a, 0x12, 0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42, 0x4a,
//!   0x52, 0x5a, 0x62, 0x6a, 0x72 (fields 1–14, all length-delimited) and
//!   `merge_field` at 0xed8d30 has the 14-arm jump table at 0x1cf5cc. Both
//!   jump tables were read and cross-checked: every address lands in an arm
//!   whose string is one of the rodata names at 0x1d02e2
//!   (`InnerHwInfo`, `platform_uuid`, `platform_serial_number_enc`,
//!   `io_mac_address`, `root_disk_uuid`, `rom`, `product_name`,
//!   `platform_serial_number`, `rom_enc`, `os_build_num`, `mlb_enc`,
//!   `platform_uuid_enc`, `root_disk_uuid_enc`, `mlb`) plus `board_id` at
//!   0x1a7430. `encode_raw` and `merge_field` agree on every number. Binary
//!   fields are prost `Bytes`: 2, 3, 5, 8, 10, 11, 12; the rest are `String`
//!   (UTF-8 validated on read). The field names and wire types match
//!   `open_absinthe::nac::HardwareConfig` (the `[[u8; 6]]` `io_mac_address`
//!   becomes 6 raw bytes in the "bytes" field) one for one.
//! * Outer `protocol_version` is a raw varint in the source; the decoded
//!   `u32` is stored as `<integer>` in `hw_info.plist` (`HardwareIdentity`), and
//!   the live plist has `protocol_version = 1640` (a `1660` template appears
//!   elsewhere, so both are accepted: the field is carried through as-is).
//!
//! `udid`: `HardwareIdentity` has a separate `udid: Option<String>` that is not
//! part of `HwInfo` (the app generates it via `generate_udid` when minting a
//! config). The wire payload supplies no UDID, so mapping leaves
//! `udid: None` (plan §3.5: "including `udid` if supplied, else `None`"); a
//! 64-char hex string is the observed shape in the live `hw_info.plist`.
//! `HardwareIdentity::get_udid()` panics on `None`, but nothing on the
//! sign-in/register path in scope calls it (plan §1 facts); WP6/WP7 must not
//! rely on `get_udid()`.
//!
//! # Accepted inputs
//!
//! * plain `OABS` bytes (UTF-8 text that starts with `OABS` is treated as raw
//!   bytes);
//! * base64 (standard or URL-safe alphabet, with or without padding,
//!   whitespace ignored);
//! * hex (case-insensitive, optional `0x` prefix, whitespace ignored).
//!
//! The AES-encrypted sharing variant (`Salted__` + OpenSSL
//! `EVP_BytesToKey`-with-MD5) is deliberately **not** accepted: the
//! passphrase field is out of scope for WP4 (plan §3.5's default), so
//! `Salted__` yields [`HardwareCodeError::NotPlain`].
//!
//! # Validation
//!
//! * all identifier fields non-empty (white space counts as empty), the
//!   five `*_enc` blobs non-empty; `platform_uuid`/`root_disk_uuid`/
//!   `device_id` are bounded at 64 bytes (not shape-checked: the live value
//!   is a UUID string but the wire schema only says `String`);
//! * `protocol_version` must fit a `u32` and be non-zero;
//! * `version`, `icloud_ua`, `aoskit_version` non-empty;
//! * `rom` 6 bytes, `io_mac_address` 6 bytes (the live `hw_info.plist` has
//!   `io_mac_address` as `Data` of 6 bytes, e.g. `q83vq83v` ≠ all-zero);
//! * `mlb` ≤ 32 bytes, `board_id` (`Mac-…`) ≤ 16 bytes;
//! * reject an all-zero/all-empty set ([`HardwareCodeError::EmptyOrZero`]);
//! * reject duplicate identifiers ([`HardwareCodeError::DuplicateIdentifiers`]):
//!   equal `platform_serial_number`/`platform_uuid`/`root_disk_uuid`, equal
//!   `rom`/`io_mac_address`, equal `mlb` and any of those, equal
//!   `board_id`/`product_name`.
//!
//! Errors carry only fixed names/kinds: [`fmt::Display`] never includes an
//! input byte (the payload is a hardware identity; `docs/security-rules.md`
//! forbids logging identifiers).

use std::fmt;


/// The literal prefix of a plain Mac-Hardware-Info payload.
pub const MAGIC: &[u8; 4] = b"OABS";
/// Prefix of the AES-encrypted sharing variant (`openssl enc -salt`).
const SALTED_MAGIC: &[u8; 8] = b"Salted__";

/// Maximum payload size we will decode. Real payloads are well under a
/// kilobyte; the cap keeps a hostile socket line from allocating without
/// bound and is not part of the wire schema.
const MAX_CODE_BYTES: usize = 16 * 1024;

/// Outer `HwInfo` field 1: `aoskit_version` (string).
pub const FIELD_OUTER_AOSKIT_VERSION: u32 = 1;
/// Outer `HwInfo` field 2: `version` (string software version, e.g. `26.3.1`).
pub const FIELD_OUTER_VERSION: u32 = 2;
/// Outer `HwInfo` field 3: `protocol_version` (varint).
pub const FIELD_OUTER_PROTOCOL_VERSION: u32 = 3;
/// Outer `HwInfo` field 4: `inner` (`InnerHwInfo` message).
pub const FIELD_OUTER_INNER: u32 = 4;
/// Outer `HwInfo` field 5: `device_id` (string, hardware UUID).
pub const FIELD_OUTER_DEVICE_ID: u32 = 5;
/// Outer `HwInfo` field 6: `icloud_ua` (string).
pub const FIELD_OUTER_ICLOUD_UA: u32 = 6;
/// Outer field count (1–6).
pub const OUTER_FIELD_COUNT: u32 = 6;
/// Inner `InnerHwInfo` field count (1–14).
pub const INNER_FIELD_COUNT: u32 = 14;

fn inner_field_name(field: u32) -> &'static str {
    match field {
        1 => "platform_uuid",
        2 => "platform_serial_number_enc",
        3 => "io_mac_address",
        4 => "root_disk_uuid",
        5 => "rom",
        6 => "product_name",
        7 => "platform_serial_number",
        8 => "rom_enc",
        9 => "os_build_num",
        10 => "mlb_enc",
        11 => "platform_uuid_enc",
        12 => "root_disk_uuid_enc",
        13 => "mlb",
        14 => "board_id",
        _ => "inner",
    }
}

fn inner_field_is_bytes(field: u32) -> bool {
    matches!(field, 2 | 3 | 5 | 8 | 10 | 11 | 12)
}

/// Fixed, content-free parser errors. Display strings never include any part
/// of the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwareCodeError {
    /// The payload is not the plain `OABS` form (e.g. the `Salted__`
    /// encrypted sharing variant, or text that is neither base64 nor hex and
    /// does not start with `OABS`).
    NotPlain,
    /// `OABS` was followed by a flag byte we do not understand.
    UnsupportedFlag(u8),
    /// The protobuf wire data is truncated, has an invalid key/varint/wire
    /// type, or a known field has the wrong wire type.
    Malformed(&'static str),
    /// A required field is absent or empty.
    MissingField(&'static str),
    /// A field is present with an invalid length or format.
    BadLength(&'static str),
    /// The identifier set is all-zero/all-empty.
    EmptyOrZero,
    /// Two identifier fields carry the same value.
    DuplicateIdentifiers,
    /// The schema/protocol version is not understood.
    UnsupportedSchema,
}

impl fmt::Display for HardwareCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPlain => f.write_str("not a plain hardware code"),
            Self::UnsupportedFlag(flag) => write!(f, "unsupported hardware code flag {flag}"),
            Self::Malformed(what) => write!(f, "malformed hardware code: {what}"),
            Self::MissingField(name) => write!(f, "hardware code missing field {name}"),
            Self::BadLength(name) => write!(f, "hardware code field {name} has an invalid value"),
            Self::EmptyOrZero => f.write_str("hardware code identifiers are all empty"),
            Self::DuplicateIdentifiers => f.write_str("hardware code identifiers are duplicated"),
            Self::UnsupportedSchema => f.write_str("unsupported hardware code schema"),
        }
    }
}

impl std::error::Error for HardwareCodeError {}

/// Parses a hardware code given as text: trimmed, then raw `OABS` if the
/// text starts with it, otherwise hex or base64 (standard or URL-safe, with
/// or without padding, whitespace ignored) of the plain payload.
pub fn parse_hardware_code(code: &str) -> Result<HardwareIdentity, HardwareCodeError> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return Err(HardwareCodeError::NotPlain);
    }
    if trimmed.as_bytes().starts_with(MAGIC) {
        return decode_plain_code(trimmed.as_bytes());
    }
    let compact: Vec<u8> = trimmed.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err(HardwareCodeError::NotPlain);
    }
    // Hex first (all digits/hex letters, even length). A base64 rendering of
    // an `OABS…` payload starts with `T0FCUw` and is never all-hex, so this
    // cannot shadow a real code.
    let hex_body = if compact.len() >= 2 && compact[0] == b'0' && (compact[1] == b'x' || compact[1] == b'X') {
        &compact[2..]
    } else {
        &compact[..]
    };
    if !hex_body.is_empty() && hex_body.len() % 2 == 0 && hex_body.iter().all(|b| b.is_ascii_hexdigit()) {
        let bytes = decode_hex(&compact).ok_or(HardwareCodeError::NotPlain)?;
        return decode_plain_code(&bytes);
    }
    if let Some(bytes) = decode_base64(&compact) {
        return decode_plain_code(&bytes);
    }
    Err(HardwareCodeError::NotPlain)
}

/// Decodes the plain `OABS | flag | protobuf(HwInfo)` form.
pub fn decode_plain_code(bytes: &[u8]) -> Result<HardwareIdentity, HardwareCodeError> {
    if bytes.len() > MAX_CODE_BYTES {
        return Err(HardwareCodeError::Malformed("payload too large"));
    }
    if bytes.starts_with(SALTED_MAGIC) {
        return Err(HardwareCodeError::NotPlain);
    }
    let rest = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or(HardwareCodeError::NotPlain)?;
    let (&flag, body) = rest
        .split_first()
        .ok_or(HardwareCodeError::Malformed("truncated after magic"))?;
    if flag != 0 {
        return Err(HardwareCodeError::UnsupportedFlag(flag));
    }
    if body.is_empty() {
        return Err(HardwareCodeError::Malformed("empty protobuf payload"));
    }
    parse_hw_info(body)
}

#[derive(Default)]
struct Outer {
    aoskit_version: Option<String>,
    version: Option<String>,
    protocol_version: Option<u64>,
    inner: Option<Vec<u8>>,
    device_id: Option<String>,
    icloud_ua: Option<String>,
}

/// Minimal protobuf wire reader. Every loop makes progress or stops; no
/// input can panic or allocate more than the cap (a length prefix is checked
/// against the remaining slice before anything is read).
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> Result<u64, HardwareCodeError> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = *self
                .buf
                .get(self.pos)
                .ok_or(HardwareCodeError::Malformed("truncated varint"))?;
            self.pos += 1;
            if shift >= 64 {
                return Err(HardwareCodeError::Malformed("varint too long"));
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], HardwareCodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(HardwareCodeError::Malformed("length out of range"))?;
        if end > self.buf.len() {
            return Err(HardwareCodeError::Malformed("truncated field"));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn length_delimited(&mut self) -> Result<&'a [u8], HardwareCodeError> {
        let len = self.varint()?;
        let len = usize::try_from(len)
            .map_err(|_| HardwareCodeError::Malformed("length out of range"))?;
        self.take(len)
    }

    fn key(&mut self) -> Result<(u32, u8), HardwareCodeError> {
        let key = self.varint()?;
        if key > u32::MAX as u64 {
            return Err(HardwareCodeError::Malformed("invalid field key"));
        }
        let field = (key >> 3) as u32;
        let wire = (key & 0x7) as u8;
        if field == 0 {
            return Err(HardwareCodeError::Malformed("invalid field number"));
        }
        if wire > 5 {
            return Err(HardwareCodeError::Malformed("invalid wire type"));
        }
        Ok((field, wire))
    }

    /// Skips a field's value of any valid wire type (unknown fields).
    fn skip(&mut self, wire: u8, depth: u32) -> Result<(), HardwareCodeError> {
        if depth > 64 {
            return Err(HardwareCodeError::Malformed("groups nested too deep"));
        }
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.take(8)?;
            }
            2 => {
                self.length_delimited()?;
            }
            3 => loop {
                if self.done() {
                    return Err(HardwareCodeError::Malformed("unterminated group"));
                }
                let (_, inner_wire) = self.key()?;
                if inner_wire == 4 {
                    return Ok(());
                }
                self.skip(inner_wire, depth + 1)?;
            },
            5 => {
                self.take(4)?;
            }
            _ => return Err(HardwareCodeError::Malformed("unexpected wire type")),
        }
        Ok(())
    }

    fn string(&mut self, field: &'static str) -> Result<String, HardwareCodeError> {
        let bytes = self.length_delimited()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| HardwareCodeError::Malformed(field))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, HardwareCodeError> {
        Ok(self.length_delimited()?.to_vec())
    }
}

fn parse_hw_info(body: &[u8]) -> Result<HardwareIdentity, HardwareCodeError> {
    let mut r = Reader::new(body);
    let mut outer = Outer::default();
    while !r.done() {
        let (field, wire) = r.key()?;
        match field {
            FIELD_OUTER_AOSKIT_VERSION => {
                if wire != 2 {
                    return Err(HardwareCodeError::Malformed("aoskit_version"));
                }
                outer.aoskit_version = Some(r.string("aoskit_version")?);
            }
            FIELD_OUTER_VERSION => {
                if wire != 2 {
                    return Err(HardwareCodeError::Malformed("version"));
                }
                outer.version = Some(r.string("version")?);
            }
            FIELD_OUTER_PROTOCOL_VERSION => {
                if wire != 0 {
                    return Err(HardwareCodeError::Malformed("protocol_version"));
                }
                outer.protocol_version = Some(r.varint()?);
            }
            FIELD_OUTER_INNER => {
                if wire != 2 {
                    return Err(HardwareCodeError::Malformed("inner"));
                }
                outer.inner = Some(r.bytes()?);
            }
            FIELD_OUTER_DEVICE_ID => {
                if wire != 2 {
                    return Err(HardwareCodeError::Malformed("device_id"));
                }
                outer.device_id = Some(r.string("device_id")?);
            }
            FIELD_OUTER_ICLOUD_UA => {
                if wire != 2 {
                    return Err(HardwareCodeError::Malformed("icloud_ua"));
                }
                outer.icloud_ua = Some(r.string("icloud_ua")?);
            }
            _ => r.skip(wire, 0)?,
        }
    }

    let inner_bytes = outer.inner.ok_or(HardwareCodeError::MissingField("inner"))?;
    let inner = parse_inner(&inner_bytes)?;

    let version = outer.version.ok_or(HardwareCodeError::MissingField("version"))?;
    let protocol_version = outer
        .protocol_version
        .ok_or(HardwareCodeError::MissingField("protocol_version"))?;
    // The wire value is a u32 in the source; require it to fit and to be a
    // positive version number (0/overflow is not a schema we know).
    let protocol_version = u32::try_from(protocol_version)
        .map_err(|_| HardwareCodeError::BadLength("protocol_version"))?;
    if protocol_version == 0 {
        return Err(HardwareCodeError::UnsupportedSchema);
    }
    let device_id = outer.device_id.ok_or(HardwareCodeError::MissingField("device_id"))?;
    let icloud_ua = outer.icloud_ua.ok_or(HardwareCodeError::MissingField("icloud_ua"))?;
    let aoskit_version = outer
        .aoskit_version
        .ok_or(HardwareCodeError::MissingField("aoskit_version"))?;
    if version.trim().is_empty() {
        return Err(HardwareCodeError::MissingField("version"));
    }
    if device_id.trim().is_empty() {
        return Err(HardwareCodeError::MissingField("device_id"));
    }
    if icloud_ua.trim().is_empty() {
        return Err(HardwareCodeError::MissingField("icloud_ua"));
    }
    if aoskit_version.trim().is_empty() {
        return Err(HardwareCodeError::MissingField("aoskit_version"));
    }
    if device_id.len() > 64 {
        return Err(HardwareCodeError::BadLength("device_id"));
    }
    if version.len() > 32 {
        return Err(HardwareCodeError::BadLength("version"));
    }
    if icloud_ua.len() > 256 {
        return Err(HardwareCodeError::BadLength("icloud_ua"));
    }
    if aoskit_version.len() > 256 {
        return Err(HardwareCodeError::BadLength("aoskit_version"));
    }

    let hw = validate_inner(inner)?;

    Ok(HardwareIdentity {
        inner: hw,
        version,
        protocol_version,
        device_id,
        icloud_ua,
        aoskit_version,
        // HwInfo carries no UDID (see module docs); the app generates one
        // when it mints a config. Plan §3.5: udid if supplied, else None.
        udid: None,
    })
}

#[derive(Default)]
struct Inner {
    platform_uuid: Option<String>,
    platform_serial_number_enc: Option<Vec<u8>>,
    io_mac_address: Option<Vec<u8>>,
    root_disk_uuid: Option<String>,
    rom: Option<Vec<u8>>,
    product_name: Option<String>,
    platform_serial_number: Option<String>,
    rom_enc: Option<Vec<u8>>,
    os_build_num: Option<String>,
    mlb_enc: Option<Vec<u8>>,
    platform_uuid_enc: Option<Vec<u8>>,
    root_disk_uuid_enc: Option<Vec<u8>>,
    mlb: Option<String>,
    board_id: Option<String>,
}

fn parse_inner(bytes: &[u8]) -> Result<Inner, HardwareCodeError> {
    let mut r = Reader::new(bytes);
    let mut inner = Inner::default();
    while !r.done() {
        let (field, wire) = r.key()?;
        if field > INNER_FIELD_COUNT {
            r.skip(wire, 0)?;
            continue;
        }
        let name = inner_field_name(field);
        if wire != 2 {
            return Err(HardwareCodeError::Malformed(name));
        }
        if inner_field_is_bytes(field) {
            let value = r.bytes()?;
            match field {
                2 => inner.platform_serial_number_enc = Some(value),
                3 => inner.io_mac_address = Some(value),
                5 => inner.rom = Some(value),
                8 => inner.rom_enc = Some(value),
                10 => inner.mlb_enc = Some(value),
                11 => inner.platform_uuid_enc = Some(value),
                12 => inner.root_disk_uuid_enc = Some(value),
                _ => { /* unreachable: inner_field_is_bytes has only these arms */ }
            }
        } else {
            let value = r.string(name)?;
            match field {
                1 => inner.platform_uuid = Some(value),
                4 => inner.root_disk_uuid = Some(value),
                6 => inner.product_name = Some(value),
                7 => inner.platform_serial_number = Some(value),
                9 => inner.os_build_num = Some(value),
                13 => inner.mlb = Some(value),
                14 => inner.board_id = Some(value),
                _ => { /* unreachable */ }
            }
        }
    }
    Ok(inner)
}

fn take_required<T>(value: Option<T>, name: &'static str) -> Result<T, HardwareCodeError> {
    value.ok_or(HardwareCodeError::MissingField(name))
}

fn validate_inner(inner: Inner) -> Result<HardwareConfig, HardwareCodeError> {
    let platform_uuid = take_required(inner.platform_uuid, "platform_uuid")?;
    let platform_serial_number_enc = take_required(inner.platform_serial_number_enc, "platform_serial_number_enc")?;
    let io_mac_address = take_required(inner.io_mac_address, "io_mac_address")?;
    let root_disk_uuid = take_required(inner.root_disk_uuid, "root_disk_uuid")?;
    let rom = take_required(inner.rom, "rom")?;
    let product_name = take_required(inner.product_name, "product_name")?;
    let platform_serial_number = take_required(inner.platform_serial_number, "platform_serial_number")?;
    let rom_enc = take_required(inner.rom_enc, "rom_enc")?;
    let os_build_num = take_required(inner.os_build_num, "os_build_num")?;
    let mlb_enc = take_required(inner.mlb_enc, "mlb_enc")?;
    let platform_uuid_enc = take_required(inner.platform_uuid_enc, "platform_uuid_enc")?;
    let root_disk_uuid_enc = take_required(inner.root_disk_uuid_enc, "root_disk_uuid_enc")?;
    let mlb = take_required(inner.mlb, "mlb")?;
    let board_id = take_required(inner.board_id, "board_id")?;

    // Identifiers non-empty (plan §3.5). White space only is treated as
    // empty.
    let required_strings: [(&'static str, &str); 7] = [
        ("platform_serial_number", &platform_serial_number),
        ("platform_uuid", &platform_uuid),
        ("root_disk_uuid", &root_disk_uuid),
        ("product_name", &product_name),
        ("os_build_num", &os_build_num),
        ("mlb", &mlb),
        ("board_id", &board_id),
    ];
    for (name, value) in required_strings {
        if value.trim().is_empty() {
            return Err(HardwareCodeError::MissingField(name));
        }
    }

    // Length limits and shapes (plan §3.5: rom 6, io_mac_address 6,
    // mlb ≤ 32, board_id ≤ 16).
    if platform_serial_number.len() > 64 {
        return Err(HardwareCodeError::BadLength("platform_serial_number"));
    }
    if platform_uuid.len() > 64 {
        return Err(HardwareCodeError::BadLength("platform_uuid"));
    }
    if root_disk_uuid.len() > 64 {
        return Err(HardwareCodeError::BadLength("root_disk_uuid"));
    }
    if product_name.len() > 64 {
        return Err(HardwareCodeError::BadLength("product_name"));
    }
    if os_build_num.len() > 32 {
        return Err(HardwareCodeError::BadLength("os_build_num"));
    }
    if mlb.len() > 32 {
        return Err(HardwareCodeError::BadLength("mlb"));
    }
    if board_id.len() > 16 {
        return Err(HardwareCodeError::BadLength("board_id"));
    }
    if rom.len() != 6 {
        return Err(HardwareCodeError::BadLength("rom"));
    }
    if io_mac_address.len() != 6 {
        return Err(HardwareCodeError::BadLength("io_mac_address"));
    }
    let enc_fields: [(&'static str, &[u8]); 5] = [
        ("platform_serial_number_enc", &platform_serial_number_enc),
        ("platform_uuid_enc", &platform_uuid_enc),
        ("root_disk_uuid_enc", &root_disk_uuid_enc),
        ("rom_enc", &rom_enc),
        ("mlb_enc", &mlb_enc),
    ];
    for (name, value) in enc_fields {
        if value.is_empty() {
            return Err(HardwareCodeError::BadLength(name));
        }
    }

    // Reject an all-zero/all-empty set. Empty is already refused above, so
    // this catches the "all zeros / zeros with separators" form.
    let zero_text = |s: &str| s.bytes().all(|b| b == b'0' || b == b'-' || b == b' ' || b == 0);
    let all_zero = zero_text(&platform_serial_number)
        && zero_text(&platform_uuid)
        && zero_text(&root_disk_uuid)
        && rom.iter().all(|b| *b == 0)
        && io_mac_address.iter().all(|b| *b == 0);
    if all_zero {
        return Err(HardwareCodeError::EmptyOrZero);
    }

    // Reject duplicate identifiers within the set (plan §3.5).
    if platform_serial_number == platform_uuid
        || platform_serial_number == root_disk_uuid
        || platform_uuid == root_disk_uuid
        || rom == io_mac_address
        || mlb == platform_serial_number
        || mlb == platform_uuid
        || mlb == root_disk_uuid
        || board_id == product_name
    {
        return Err(HardwareCodeError::DuplicateIdentifiers);
    }

    let io_mac_address: [u8; 6] = io_mac_address
        .try_into()
        .map_err(|_| HardwareCodeError::BadLength("io_mac_address"))?;

    Ok(HardwareConfig {
        product_name,
        io_mac_address,
        platform_serial_number,
        platform_uuid,
        root_disk_uuid,
        board_id,
        os_build_num,
        platform_serial_number_enc,
        platform_uuid_enc,
        root_disk_uuid_enc,
        rom,
        rom_enc,
        mlb,
        mlb_enc,
    })
}

/// Encodes a `HardwareIdentity` as the plain `OABS | 0x00 | HwInfo` payload using
/// the field numbers recovered above: the exact wire reverse of
/// [`decode_plain_code`] for every field `HwInfo` carries (the `udid` is not
/// part of `HwInfo` and is not encoded).
pub fn encode_plain_code(config: &HardwareIdentity) -> Vec<u8> {
    let mut inner = Vec::new();
    let hw = &config.inner;
    put_string(&mut inner, 1, &hw.platform_uuid);
    put_bytes(&mut inner, 2, &hw.platform_serial_number_enc);
    put_bytes(&mut inner, 3, &hw.io_mac_address);
    put_string(&mut inner, 4, &hw.root_disk_uuid);
    put_bytes(&mut inner, 5, &hw.rom);
    put_string(&mut inner, 6, &hw.product_name);
    put_string(&mut inner, 7, &hw.platform_serial_number);
    put_bytes(&mut inner, 8, &hw.rom_enc);
    put_string(&mut inner, 9, &hw.os_build_num);
    put_bytes(&mut inner, 10, &hw.mlb_enc);
    put_bytes(&mut inner, 11, &hw.platform_uuid_enc);
    put_bytes(&mut inner, 12, &hw.root_disk_uuid_enc);
    put_string(&mut inner, 13, &hw.mlb);
    put_string(&mut inner, 14, &hw.board_id);

    let mut outer = Vec::new();
    put_string(&mut outer, FIELD_OUTER_AOSKIT_VERSION, &config.aoskit_version);
    put_string(&mut outer, FIELD_OUTER_VERSION, &config.version);
    put_varint_field(&mut outer, FIELD_OUTER_PROTOCOL_VERSION, config.protocol_version as u64);
    put_bytes(&mut outer, FIELD_OUTER_INNER, &inner);
    put_string(&mut outer, FIELD_OUTER_DEVICE_ID, &config.device_id);
    put_string(&mut outer, FIELD_OUTER_ICLOUD_UA, &config.icloud_ua);

    let mut out = Vec::with_capacity(MAGIC.len() + 1 + outer.len());
    out.extend_from_slice(MAGIC);
    out.push(0);
    out.extend_from_slice(&outer);
    out
}

fn put_key(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, ((field as u64) << 3) | wire as u64);
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    put_key(out, field, 0);
    put_varint(out, value);
}

fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_key(out, field, 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn put_string(out: &mut Vec<u8>, field: u32, value: &str) {
    put_bytes(out, field, value.as_bytes());
}

// --- text decoding (base64/hex); pure std, no dependency on the `base64`
// crate so the parser stays self-contained.

fn decode_hex(bytes: &[u8]) -> Option<Vec<u8>> {
    let bytes = if bytes.len() >= 2 && bytes[0] == b'0' && (bytes[1] == b'x' || bytes[1] == b'X') {
        &bytes[2..]
    } else {
        bytes
    };
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Standard or URL-safe base64, optional padding. Returns `None` on any
/// invalid character or impossible length/padding.
fn decode_base64(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut pad = 0usize;
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        pad += 1;
    }
    if pad > 2 || bytes[..end].contains(&b'=') {
        return None;
    }
    let len = end;
    if len % 4 == 1 {
        return None;
    }
    if pad > 0 && (len + pad) % 4 != 0 {
        return None;
    }
    if len > MAX_CODE_BYTES * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(len / 4 * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in &bytes[..len] {
        let v = b64_val(b)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}


/// Hardware fields of a Mac-Hardware-Info payload. Mirrors rustpush's
/// `MacOSConfig.inner`; the live backend converts this one-to-one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareConfig {
    pub product_name: String,
    pub io_mac_address: [u8; 6],
    pub platform_serial_number: String,
    pub platform_uuid: String,
    pub root_disk_uuid: String,
    pub board_id: String,
    pub os_build_num: String,
    pub platform_serial_number_enc: Vec<u8>,
    pub platform_uuid_enc: Vec<u8>,
    pub root_disk_uuid_enc: Vec<u8>,
    pub rom: Vec<u8>,
    pub rom_enc: Vec<u8>,
    pub mlb: String,
    pub mlb_enc: Vec<u8>,
}

/// The full MacOS-shaped hardware identity. The crate never invents a UDID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareIdentity {
    pub inner: HardwareConfig,
    pub version: String,
    pub protocol_version: u32,
    pub device_id: String,
    pub icloud_ua: String,
    pub aoskit_version: String,
    pub udid: Option<String>,
}
