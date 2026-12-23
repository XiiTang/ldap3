use std::io;
#[cfg(feature = "gssapi")]
use std::sync::RwLock;
#[cfg(feature = "gssapi")]
use std::sync::{Arc, Mutex};

use crate::RequestId;
use crate::controls::{Control, RawControl};
use crate::controls_impl::{build_tag, parse_controls};
use crate::search::SearchItem;

use lber::common::TagClass;
use lber::parse::parse_uint;
use lber::structure::{PL, StructureTag};
use lber::structures::{ASNTag, Integer, Sequence, Tag};
use lber::universal::Types;
use lber::write;

use bytes::{Buf, BytesMut};
#[cfg(feature = "gssapi")]
use cross_krb5::{ClientCtx, K5Ctx};
use tokio::sync::{mpsc, oneshot};
use tokio_util::codec::{Decoder, Encoder};

pub(crate) struct LdapCodec {
    #[cfg(feature = "gssapi")]
    pub(crate) has_decoded_data: bool,
    #[cfg(feature = "gssapi")]
    pub(crate) sasl_param: Arc<RwLock<(bool, u32)>>, // sasl_wrap, sasl_max_send
    #[cfg(feature = "gssapi")]
    pub(crate) client_ctx: Arc<Mutex<Option<ClientCtx>>>,
}

pub(crate) type MaybeControls = Option<Vec<RawControl>>;
pub(crate) type ItemSender = mpsc::UnboundedSender<(SearchItem, Vec<Control>)>;
pub(crate) type ResultSender = oneshot::Sender<(Tag, Vec<Control>)>;

#[derive(Debug)]
pub enum MiscSender {
    #[cfg(any(feature = "tls-native", feature = "tls-rustls"))]
    Cert(oneshot::Sender<Option<Vec<u8>>>),
}

#[derive(Debug)]
pub enum LdapOp {
    Single,
    Search(ItemSender),
    Abandon(RequestId),
    Unbind,
}

#[allow(clippy::type_complexity)]
fn decode_inner(buf: &mut BytesMut) -> Result<Option<(RequestId, (Tag, Vec<Control>))>, io::Error> {
    let decoding_error = io::Error::new(io::ErrorKind::Other, "decoding error");
    let mut parser = lber::Parser::new();
    let binding = parser.parse(buf);
    let (i, tag) = match binding {
        Err(e) if e.is_incomplete() => return Ok(None),
        Err(_e) => return Err(decoding_error),
        Ok((i, ref tag)) => (i, tag),
    };
    buf.advance(buf.len() - i.len());
    let tag = tag.clone();
    let mut tags = match tag
        .match_id(Types::Sequence as u64)
        .and_then(|t| t.expect_constructed())
    {
        Some(tags) => tags,
        None => return Err(decoding_error),
    };
    // LDAPMessage ::= SEQUENCE { messageID, protocolOp, controls [0] OPTIONAL }
    //
    // RFC 4511, Section 4: trailing components with unrecognized tags must be
    // ignored, so only the first three elements are examined. This also skips
    // the response name that Active Directory incorrectly places after the
    // ExtendedResponse in a Notice of Disconnection, where controls belong.
    tags.truncate(3);
    let maybe_controls = if tags.len() == 3 { tags.pop() } else { None };
    let controls = match maybe_controls {
        Some(
            controls @ StructureTag {
                id: 0,
                class: TagClass::Context,
                ..
            },
        ) => match controls.payload {
            PL::C(_) => parse_controls(controls),
            PL::P(_) => return Err(decoding_error),
        },
        _ => vec![],
    };
    let protoop = tags.pop().expect("element");
    let msgid = match parse_uint(
        tags.pop()
            .expect("element")
            .match_class(TagClass::Universal)
            .and_then(|t| t.match_id(Types::Integer as u64))
            .and_then(|t| t.expect_primitive())
            .expect("message id")
            .as_slice(),
    ) {
        Ok((_, id)) => id as i32,
        _ => return Err(decoding_error),
    };
    Ok(Some((msgid, (Tag::StructureTag(protoop), controls))))
}

impl Decoder for LdapCodec {
    type Item = (RequestId, (Tag, Vec<Control>));
    type Error = io::Error;

    #[cfg(not(feature = "gssapi"))]
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        decode_inner(buf)
    }

    #[cfg(feature = "gssapi")]
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        const U32_SIZE: usize = std::mem::size_of::<u32>();

        let sasl_wrap = { self.sasl_param.read().expect("sasl param").0 };
        if !sasl_wrap || buf.is_empty() {
            return decode_inner(buf);
        }
        if self.has_decoded_data {
            let res = decode_inner(buf);
            if res.is_ok() && buf.is_empty() {
                self.has_decoded_data = false;
            }
            return res;
        }
        if buf.len() < U32_SIZE {
            return Err(io::Error::new(io::ErrorKind::Other, "invalid SASL buffer"));
        }
        let sasl_len = u32::from_be_bytes(buf[0..U32_SIZE].try_into().unwrap());
        if buf.len() - U32_SIZE < sasl_len as usize {
            return Ok(None);
        }
        buf.advance(U32_SIZE);
        let client_opt = &mut *self.client_ctx.lock().expect("client ctx lock");
        let client_ctx = client_opt.as_mut().expect("client Option mut ref");
        let mut decoded = client_ctx.unwrap_iov(sasl_len as usize, buf).map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("gss_unwrap error: {:#}", e))
        })?;
        let res = decode_inner(&mut decoded);
        if res.is_ok() && !decoded.is_empty() && buf.is_empty() {
            buf.extend(decoded);
            self.has_decoded_data = true;
        }
        res
    }
}

#[cfg(not(feature = "gssapi"))]
#[inline]
fn maybe_wrap(
    _codec: &mut LdapCodec,
    outstruct: StructureTag,
    into: &mut BytesMut,
) -> io::Result<()> {
    write::encode_into(into, outstruct)?;
    Ok(())
}

#[cfg(feature = "gssapi")]
fn maybe_wrap(
    codec: &mut LdapCodec,
    outstruct: StructureTag,
    into: &mut BytesMut,
) -> io::Result<()> {
    let mut out_buf = BytesMut::new();
    write::encode_into(&mut out_buf, outstruct)?;
    let (sasl_wrap, sasl_send_max) = {
        let sasl_param = codec.sasl_param.read().expect("sasl param");
        (sasl_param.0, sasl_param.1)
    };
    if sasl_wrap {
        let client_opt = &mut *codec.client_ctx.lock().expect("client_ctx lock");
        let client_ctx = client_opt.as_mut().expect("client Option mut ref");
        if sasl_send_max > 0 && out_buf.len() > sasl_send_max as usize {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "buffer too large for GSSAPI: {} > {}",
                    out_buf.len(),
                    sasl_send_max
                ),
            ));
        }
        let sasl_buf = client_ctx.wrap(true, &out_buf).map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("gss_wrap error: {:#}", e))
        })?;
        let sasl_len = (sasl_buf.len() as u32).to_be_bytes();
        into.extend(&sasl_len);
        into.extend(&*sasl_buf);
    } else {
        into.extend(&out_buf);
    }
    Ok(())
}

impl Encoder<(RequestId, Tag, MaybeControls)> for LdapCodec {
    type Error = io::Error;

    fn encode(
        &mut self,
        msg: (RequestId, Tag, MaybeControls),
        into: &mut BytesMut,
    ) -> io::Result<()> {
        let (id, tag, controls) = msg;
        let outstruct = {
            let mut msg = vec![
                Tag::Integer(Integer {
                    inner: id as i64,
                    ..Default::default()
                }),
                tag,
            ];
            if let Some(controls) = controls {
                msg.push(Tag::StructureTag(StructureTag {
                    id: 0,
                    class: TagClass::Context,
                    payload: PL::C(controls.into_iter().map(build_tag).collect()),
                }));
            }
            Tag::Sequence(Sequence {
                inner: msg,
                ..Default::default()
            })
            .into_structure()
        };
        maybe_wrap(self, outstruct, into)?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::decode_inner;
    use crate::controls::{Control, RawControl};

    use bytes::BytesMut;
    use lber::common::TagClass;
    use lber::structure::StructureTag;
    use lber::structures::Tag;

    const MSGID: &[u8] = &[0x02, 0x01, 0x05];
    // DelResponse: success, empty matchedDN and diagnosticMessage.
    const DEL_RESPONSE: &[u8] = &[0x6B, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
    // Context-specific [2], not defined for LDAPMessage.
    const UNKNOWN: &[u8] = &[0xA2, 0x03, 0x04, 0x01, 0x00];

    fn message(parts: &[&[u8]]) -> BytesMut {
        let content = parts.concat();
        let mut buf = BytesMut::from(&[0x30, content.len() as u8][..]);
        buf.extend_from_slice(&content);
        buf
    }

    fn decode(parts: &[&[u8]]) -> (i32, StructureTag, Vec<Control>) {
        let mut buf = message(parts);
        let (id, (tag, controls)) = decode_inner(&mut buf).unwrap().unwrap();
        assert!(buf.is_empty());
        match tag {
            Tag::StructureTag(op) => (id, op, controls),
            _ => unreachable!(),
        }
    }

    fn raw(controls: &[Control]) -> Vec<(&str, bool, Option<&[u8]>)> {
        controls
            .iter()
            .map(|Control(_, RawControl { ctype, crit, val })| {
                (ctype.as_str(), *crit, val.as_deref())
            })
            .collect()
    }

    #[test]
    fn trailing_component_after_operation_is_ignored() {
        let (id, op, controls) = decode(&[MSGID, DEL_RESPONSE, UNKNOWN]);
        assert_eq!(id, 5);
        assert_eq!((op.class, op.id), (TagClass::Application, 11));
        assert!(controls.is_empty());
    }

    #[test]
    fn trailing_component_after_controls_is_ignored() {
        let controls = [
            0xA0, 0x09, 0x30, 0x07, 0x04, 0x05, b'1', b'.', b'2', b'.', b'3',
        ];
        let (id, op, controls) = decode(&[MSGID, DEL_RESPONSE, &controls, UNKNOWN]);
        assert_eq!(id, 5);
        assert_eq!((op.class, op.id), (TagClass::Application, 11));
        assert_eq!(raw(&controls), [("1.2.3", false, None)]);
    }

    #[test]
    fn trailing_component_in_control_is_ignored() {
        // Unknown [1] after the control type.
        let first = [
            0x30, 0x09, 0x04, 0x05, b'1', b'.', b'2', b'.', b'3', 0xA1, 0x00,
        ];
        // Unknown [5] after criticality and value.
        let second = [
            0x30, 0x0F, 0x04, 0x05, b'1', b'.', b'2', b'.', b'4', 0x01, 0x01, 0xFF, 0x04, 0x01,
            0xAB, 0x85, 0x00,
        ];
        // Unknown primitive [4] after criticality, not a controlValue.
        let third = [
            0x30, 0x0D, 0x04, 0x05, b'1', b'.', b'2', b'.', b'5', 0x01, 0x01, 0xFF, 0x84, 0x01,
            0xCD,
        ];
        let controls = [&[0xA0, 0x2B][..], &first, &second, &third].concat();
        let (_, op, controls) = decode(&[MSGID, DEL_RESPONSE, &controls]);
        assert_eq!((op.class, op.id), (TagClass::Application, 11));
        assert_eq!(
            raw(&controls),
            [
                ("1.2.3", false, None),
                ("1.2.4", true, Some(&[0xAB][..])),
                ("1.2.5", true, None)
            ]
        );
    }

    #[test]
    fn ad_notice_of_disconnection_name_is_ignored() {
        // ExtendedResponse with resultCode unavailable, followed by its
        // responseName outside the ExtendedResponse.
        let ext_response = [0x78, 0x07, 0x0A, 0x01, 0x34, 0x04, 0x00, 0x04, 0x00];
        let mut name = vec![0x8A, 22];
        name.extend_from_slice(b"1.3.6.1.4.1.1466.20036");
        let (id, op, controls) = decode(&[&[0x02, 0x01, 0x00], &ext_response, &name]);
        assert_eq!(id, 0);
        assert_eq!((op.class, op.id), (TagClass::Application, 24));
        assert!(controls.is_empty());
    }
}
