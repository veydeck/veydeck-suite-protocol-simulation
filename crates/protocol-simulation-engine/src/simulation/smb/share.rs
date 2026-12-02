//! 固定合成共享；所有文件与目录操作只访问连接内状态和静态字节。
use super::{STATUS_ACCESS_DENIED, error, header, u16_at, utf16};
use anyhow::{Context, ensure};
use std::collections::HashMap;

const INVALID_PARAMETER: u32 = 0xc000_000d;
const INVALID_HANDLE: u32 = 0xc000_0008;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const READ_ACCESS: u32 = 0x0012_0089;
const CONTENT: &[u8] =
    b"Internal file service\r\nService status: healthy\r\nContact: IT Operations\r\n";
const NAME: &str = "README.txt";
const CREATED: u64 = 133_485_408_000_000_000;

/// 合成节点只区分根目录和说明文件。
#[derive(Clone, Copy)]
enum Node {
    Root,
    Readme,
}

impl Node {
    /// 返回稳定的合成属性。
    fn attributes(self) -> u32 {
        match self {
            Self::Root => 0x10,
            Self::Readme => 0x21,
        }
    }
    /// 返回合成文件长度。
    fn size(self) -> u64 {
        match self {
            Self::Root => 0,
            Self::Readme => CONTENT.len() as u64,
        }
    }
    /// 返回合成分配空间。
    fn allocation(self) -> u64 {
        match self {
            Self::Root => 0,
            Self::Readme => 4096,
        }
    }
    /// 返回稳定且互不重复的节点编号。
    fn index(self) -> u64 {
        match self {
            Self::Root => 1,
            Self::Readme => 2,
        }
    }
    /// 返回共享内名称。
    fn name(self) -> &'static str {
        match self {
            Self::Root => "\\",
            Self::Readme => NAME,
        }
    }
}

/// 句柄及目录枚举游标不会跨越连接或认证会话。
struct OpenHandle {
    node: Node,
    enumerated: bool,
}

/// 每个认证会话至多连接一个共享，并打开三十二个句柄。
#[derive(Default)]
pub(super) struct Share {
    connected: bool,
    handles: HashMap<[u8; 16], OpenHandle>,
}

/// 从请求读取固定长度数组并检查边界。
fn array<const N: usize>(request: &[u8], offset: usize) -> anyhow::Result<[u8; N]> {
    request
        .get(offset..offset + N)
        .context("truncated SMB share request")?
        .try_into()
        .map_err(Into::into)
}
/// 从请求读取整数。
fn u32_at(request: &[u8], offset: usize) -> anyhow::Result<u32> {
    Ok(u32::from_le_bytes(array(request, offset)?))
}
/// 从请求读取文件偏移。
fn u64_at(request: &[u8], offset: usize) -> anyhow::Result<u64> {
    Ok(u64::from_le_bytes(array(request, offset)?))
}
/// 按绝对报文偏移读取严格的 UTF-16 字符串。
fn name_at(request: &[u8], offset: usize, length: usize, minimum: usize) -> anyhow::Result<String> {
    ensure!(
        length.is_multiple_of(2) && length <= 2048 && (length == 0 || offset >= minimum),
        "invalid SMB name buffer"
    );
    if length == 0 {
        return Ok(String::new());
    }
    let bytes = request
        .get(offset..offset + length)
        .context("truncated SMB name")?;
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| u16::from_le_bytes(*v))
        .collect();
    let value = String::from_utf16(&words)?;
    ensure!(!value.chars().any(char::is_control), "invalid SMB name");
    Ok(value)
}
/// 写入协议固定宽度字段。
fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
/// 写入协议固定宽度字段。
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
/// 写入协议固定宽度字段。
fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
/// 构建当前合成共享的成功响应。
fn response(request: &[u8], command: u16, body: Vec<u8>) -> Vec<u8> {
    let mut head = header(request, command, 0, 1);
    head[36..40].copy_from_slice(&1_u32.to_le_bytes());
    [head, body].concat()
}
/// 返回带长度和偏移的数据响应。
fn output(request: &[u8], command: u16, bytes: Vec<u8>, limit: u32) -> Vec<u8> {
    if bytes.len() > limit as usize {
        return error(request, command, 0xc000_0023);
    }
    let mut body = vec![0; 8];
    put16(&mut body, 0, 9);
    put16(&mut body, 2, 72);
    put32(&mut body, 4, bytes.len() as u32);
    body.extend(bytes);
    response(request, command, body)
}
/// 返回标准基本文件属性。
fn basic(node: Node) -> Vec<u8> {
    let mut bytes = vec![0; 40];
    for offset in [0, 8, 16, 24] {
        put64(&mut bytes, offset, CREATED);
    }
    put32(&mut bytes, 32, node.attributes());
    bytes
}
/// 返回标准长度、链接和目录标记。
fn standard(node: Node) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    put64(&mut bytes, 0, node.allocation());
    put64(&mut bytes, 8, node.size());
    put32(&mut bytes, 16, 1);
    bytes[21] = u8::from(matches!(node, Node::Root));
    bytes
}

impl Share {
    /// 清理认证会话中的共享和句柄。
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    /// 派发只读共享命令；畸形请求返回协议错误，不访问宿主文件系统。
    pub(super) fn handle(&mut self, request: &[u8], command: u16) -> Vec<u8> {
        self.dispatch(request, command)
            .unwrap_or_else(|_| error(request, command, INVALID_PARAMETER))
    }

    /// 对请求结构、共享和句柄执行顺序校验。
    fn dispatch(&mut self, r: &[u8], command: u16) -> anyhow::Result<Vec<u8>> {
        if command == 3 {
            return self.connect(r);
        }
        if !self.connected || u32_at(r, 36)? != 1 {
            return Ok(error(r, command, 0xc000_00cc));
        }
        match command {
            4 => {
                ensure!(u16_at(r, 64)? == 4, "invalid SMB tree disconnect");
                self.clear();
                Ok(response(r, 4, vec![4, 0, 0, 0]))
            }
            5 => self.create(r),
            6 => self.close(r),
            8 => self.read(r),
            14 => self.directory(r),
            16 => self.info(r),
            9 | 17 => Ok(error(r, command, STATUS_ACCESS_DENIED)),
            _ => Ok(error(r, command, NOT_SUPPORTED)),
        }
    }

    /// 只接受 Public 共享的规范 UNC 路径。
    fn connect(&mut self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(u16_at(r, 64)? == 9, "invalid SMB tree connect");
        let path = name_at(r, u16_at(r, 68)? as usize, u16_at(r, 70)? as usize, 72)?;
        let components: Vec<_> = path
            .strip_prefix("\\\\")
            .unwrap_or_default()
            .split('\\')
            .collect();
        if components.len() != 2
            || components[0].is_empty()
            || !components[1].eq_ignore_ascii_case("Public")
        {
            return Ok(error(r, 3, 0xc000_00cc));
        }
        if self.connected {
            return Ok(error(r, 3, STATUS_ACCESS_DENIED));
        }
        self.connected = true;
        let mut body = vec![0; 16];
        put16(&mut body, 0, 16);
        body[2] = 1;
        put32(&mut body, 12, READ_ACCESS);
        Ok(response(r, 3, body))
    }

    /// 只允许打开既有合成节点，拒绝创建、覆盖、删除和写访问。
    fn create(&mut self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(
            r.len() >= 120 && u16_at(r, 64)? == 57,
            "invalid SMB create request"
        );
        let access = u32_at(r, 88)?;
        let disposition = u32_at(r, 100)?;
        let options = u32_at(r, 104)?;
        if access & !(READ_ACCESS | 0x8200_0000) != 0 || disposition != 1 || options & 0x1000 != 0 {
            return Ok(error(r, 5, STATUS_ACCESS_DENIED));
        }
        if u32_at(r, 116)? != 0 {
            return Ok(error(r, 5, NOT_SUPPORTED));
        }
        let name = name_at(r, u16_at(r, 108)? as usize, u16_at(r, 110)? as usize, 120)?;
        let node = if name.is_empty() {
            Node::Root
        } else if name.eq_ignore_ascii_case(NAME) {
            Node::Readme
        } else {
            return Ok(error(r, 5, 0xc000_0034));
        };
        if matches!(node, Node::Readme) && options & 1 != 0 {
            return Ok(error(r, 5, 0xc000_0103));
        }
        if matches!(node, Node::Root) && options & 0x40 != 0 {
            return Ok(error(r, 5, 0xc000_00ba));
        }
        if self.handles.len() >= 32 {
            return Ok(error(r, 5, 0xc000_009a));
        }
        let id = *uuid::Uuid::now_v7().as_bytes();
        self.handles.insert(
            id,
            OpenHandle {
                node,
                enumerated: false,
            },
        );
        let mut body = vec![0; 88];
        put16(&mut body, 0, 89);
        put32(&mut body, 4, 1);
        for offset in [8, 16, 24, 32] {
            put64(&mut body, offset, CREATED);
        }
        put64(&mut body, 40, node.allocation());
        put64(&mut body, 48, node.size());
        put32(&mut body, 56, node.attributes());
        body[64..80].copy_from_slice(&id);
        Ok(response(r, 5, body))
    }

    /// 释放当前会话的句柄，重复关闭返回无效句柄。
    fn close(&mut self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(u16_at(r, 64)? == 24, "invalid SMB close request");
        let id = array(r, 72)?;
        let Some(handle) = self.handles.remove(&id) else {
            return Ok(error(r, 6, INVALID_HANDLE));
        };
        let mut body = vec![0; 60];
        put16(&mut body, 0, 60);
        put16(&mut body, 2, u16_at(r, 66)? & 1);
        for offset in [8, 16, 24, 32] {
            put64(&mut body, offset, CREATED);
        }
        put64(&mut body, 40, handle.node.allocation());
        put64(&mut body, 48, handle.node.size());
        put32(&mut body, 56, handle.node.attributes());
        Ok(response(r, 6, body))
    }

    /// 按偏移和长度读取合成字节，限制单次响应不超过协商上限。
    fn read(&self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(
            r.len() >= 112 && u16_at(r, 64)? == 49,
            "invalid SMB read request"
        );
        let Some(handle) = self.handles.get(&array::<16>(r, 80)?) else {
            return Ok(error(r, 8, INVALID_HANDLE));
        };
        if matches!(handle.node, Node::Root) {
            return Ok(error(r, 8, 0xc000_00ba));
        }
        let length = u32_at(r, 68)? as usize;
        if length > 65536 || u32_at(r, 100)? != 0 || u16_at(r, 110)? != 0 {
            return Ok(error(r, 8, INVALID_PARAMETER));
        }
        let offset = usize::try_from(u64_at(r, 72)?).unwrap_or(usize::MAX);
        if offset >= CONTENT.len() && length != 0 {
            return Ok(error(r, 8, 0xc000_0011));
        }
        let data = if length == 0 {
            &[][..]
        } else {
            &CONTENT[offset..offset.saturating_add(length).min(CONTENT.len())]
        };
        if data.len() < u32_at(r, 96)? as usize {
            return Ok(error(r, 8, 0xc000_0011));
        }
        let mut body = vec![0; 16];
        put16(&mut body, 0, 17);
        body[2] = 80;
        put32(&mut body, 4, data.len() as u32);
        body.extend(data);
        Ok(response(r, 8, body))
    }

    /// 枚举唯一的合成文件，记录游标并遵守输出缓冲区大小。
    fn directory(&mut self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(
            r.len() >= 96 && u16_at(r, 64)? == 33,
            "invalid SMB query directory request"
        );
        let class = r[66];
        let flags = r[67];
        if flags & !0x13 != 0 {
            return Ok(error(r, 14, INVALID_PARAMETER));
        }
        let prefix = match class {
            1 => 64,
            2 => 68,
            3 => 94,
            12 => 12,
            37 => 104,
            38 => 80,
            _ => return Ok(error(r, 14, 0xc000_0003)),
        };
        let pattern = name_at(r, u16_at(r, 88)? as usize, u16_at(r, 90)? as usize, 96)?;
        let limit = u32_at(r, 92)?;
        let Some(handle) = self.handles.get_mut(&array::<16>(r, 72)?) else {
            return Ok(error(r, 14, INVALID_HANDLE));
        };
        if !matches!(handle.node, Node::Root) {
            return Ok(error(r, 14, 0xc000_0103));
        }
        if flags & 0x11 != 0 {
            handle.enumerated = false;
        }
        if handle.enumerated
            || !(pattern.is_empty() || pattern == "*" || pattern.eq_ignore_ascii_case(NAME))
        {
            return Ok(error(r, 14, 0x8000_0006));
        }
        let name = utf16(NAME);
        if (prefix + name.len()) > limit as usize {
            return Ok(error(r, 14, 0xc000_0023));
        }
        let mut entry = vec![0; prefix];
        if class == 12 {
            put32(&mut entry, 8, name.len() as u32);
        } else {
            for offset in [8, 16, 24, 32] {
                put64(&mut entry, offset, CREATED);
            }
            put64(&mut entry, 40, CONTENT.len() as u64);
            put64(&mut entry, 48, 4096);
            put32(&mut entry, 56, Node::Readme.attributes());
            put32(&mut entry, 60, name.len() as u32);
            if class == 37 {
                put64(&mut entry, 96, 2);
            } else if class == 38 {
                put64(&mut entry, 72, 2);
            }
        }
        entry.extend(name);
        handle.enumerated = true;
        Ok(output(r, 14, entry, limit))
    }

    /// 提供合成文件信息及只读卷信息，不读取真实磁盘元数据。
    fn info(&self, r: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(
            r.len() >= 104 && u16_at(r, 64)? == 41,
            "invalid SMB query info request"
        );
        let Some(handle) = self.handles.get(&array::<16>(r, 88)?) else {
            return Ok(error(r, 16, INVALID_HANDLE));
        };
        let node = handle.node;
        if u32_at(r, 76)? != 0 {
            return Ok(error(r, 16, NOT_SUPPORTED));
        }
        let class = r[67];
        let data = if r[66] == 1 {
            match class {
                4 => basic(node),
                5 => standard(node),
                6 => node.index().to_le_bytes().to_vec(),
                7 => vec![0; 4],
                9 => {
                    let name = utf16(node.name());
                    [(name.len() as u32).to_le_bytes().to_vec(), name].concat()
                }
                14 => vec![0; 8],
                18 => {
                    let mut data = [
                        basic(node),
                        standard(node),
                        node.index().to_le_bytes().to_vec(),
                        vec![0; 4],
                        READ_ACCESS.to_le_bytes().to_vec(),
                        vec![0; 16],
                    ]
                    .concat();
                    let name = utf16(node.name());
                    data.extend((name.len() as u32).to_le_bytes());
                    data.extend(name);
                    data
                }
                34 => {
                    let mut data = vec![0; 56];
                    for offset in [0, 8, 16, 24] {
                        put64(&mut data, offset, CREATED);
                    }
                    put64(&mut data, 32, node.allocation());
                    put64(&mut data, 40, node.size());
                    put32(&mut data, 48, node.attributes());
                    data
                }
                35 => [node.attributes().to_le_bytes().to_vec(), vec![0; 4]].concat(),
                _ => return Ok(error(r, 16, 0xc000_0003)),
            }
        } else if r[66] == 2 {
            match class {
                1 => {
                    let label = utf16("Public");
                    let mut data = vec![0; 18];
                    put64(&mut data, 0, CREATED);
                    put32(&mut data, 8, 1);
                    put32(&mut data, 12, label.len() as u32);
                    data.extend(label);
                    data
                }
                3 => {
                    let mut data = vec![0; 24];
                    put64(&mut data, 0, 1024);
                    put64(&mut data, 8, 1024);
                    put32(&mut data, 16, 8);
                    put32(&mut data, 20, 512);
                    data
                }
                4 => [7_u32.to_le_bytes(), 0x10_u32.to_le_bytes()].concat(),
                5 => {
                    let name = utf16("NTFS");
                    let mut data = vec![0; 12];
                    put32(&mut data, 0, 0x80006);
                    put32(&mut data, 4, 255);
                    put32(&mut data, 8, name.len() as u32);
                    data.extend(name);
                    data
                }
                7 => {
                    let mut data = vec![0; 32];
                    for offset in [0, 8, 16] {
                        put64(&mut data, offset, 1024);
                    }
                    put32(&mut data, 24, 8);
                    put32(&mut data, 28, 512);
                    data
                }
                _ => return Ok(error(r, 16, 0xc000_0003)),
            }
        } else {
            return Ok(error(r, 16, NOT_SUPPORTED));
        };
        Ok(output(r, 16, data, u32_at(r, 68)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造已连接共享上的最小 CREATE 请求。
    fn create_request(name: &str, access: u32, disposition: u32) -> Vec<u8> {
        let mut request = header(&[], 5, 0, 1);
        request.resize(120, 0);
        put32(&mut request, 36, 1);
        put16(&mut request, 64, 57);
        put32(&mut request, 88, access);
        put32(&mut request, 100, disposition);
        let name = utf16(name);
        put16(&mut request, 108, 120);
        put16(&mut request, 110, name.len() as u16);
        request.extend(name);
        request
    }
    /// 读取断言中的协议状态码。
    fn status(reply: &[u8]) -> u32 {
        u32::from_le_bytes(reply[8..12].try_into().unwrap())
    }

    #[test]
    fn rejects_mutation_and_traversal_before_allocating_handles() {
        let mut share = Share {
            connected: true,
            ..Default::default()
        };
        for request in [
            create_request(NAME, 0x40000000, 1),
            create_request(NAME, READ_ACCESS, 2),
        ] {
            assert_eq!(status(&share.handle(&request, 5)), STATUS_ACCESS_DENIED);
        }
        for name in [
            "../README.txt",
            "..\\README.txt",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
        ] {
            assert_eq!(
                status(&share.handle(&create_request(name, READ_ACCESS, 1), 5)),
                0xc0000034
            );
        }
        assert!(share.handles.is_empty());
    }

    #[test]
    fn handles_are_bounded_and_isolated_and_clear_revokes_them() {
        let mut share = Share {
            connected: true,
            ..Default::default()
        };
        let request = create_request(NAME, READ_ACCESS, 1);
        let first = share.handle(&request, 5);
        assert_eq!(status(&first), 0);
        for _ in 1..32 {
            assert_eq!(status(&share.handle(&request, 5)), 0);
        }
        assert_eq!(status(&share.handle(&request, 5)), 0xc000009a);
        let mut close = header(&[], 6, 0, 1);
        close.resize(88, 0);
        put32(&mut close, 36, 1);
        put16(&mut close, 64, 24);
        close[72..88].copy_from_slice(&first[128..144]);
        let mut other = Share {
            connected: true,
            ..Default::default()
        };
        assert_eq!(status(&other.handle(&close, 6)), INVALID_HANDLE);
        assert_eq!(status(&share.handle(&close, 6)), 0);
        assert_eq!(status(&share.handle(&close, 6)), INVALID_HANDLE);
        share.clear();
        assert!(share.handles.is_empty());
        assert!(!share.connected);
    }
}
