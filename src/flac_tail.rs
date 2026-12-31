//! 定位 FLAC 文件尾部的容器残留字节。
//!
//! QQ 音乐的加密容器在音频负载之后还会附加一段尾部数据，解密时会被一并写出，
//! 导致严格解码器（ffmpeg 等）在 EOF 处报 `invalid sync code`，而音频本身逐比特正确。
//! 这里按 FLAC 自身的帧结构（帧头 CRC-8 + 帧尾 CRC-16）逐帧校验，找出最后一帧的
//! 真实结束位置，末尾多出来的字节即为需要裁掉的残留。
//!
//! 只做「定位」，不修改文件：调用方拿到长度后自行截断。

/// 单文件可裁剪的字节上限。实测残留为十余到几十字节，4096 足够宽松。
const MAX_TRIM: usize = 4096;

/// 返回需要从文件末尾裁掉的字节数。
/// - `Some(0)`：文件尾部干净，无需处理
/// - `Some(n)`：末尾有 n 字节残留，裁掉即可
/// - `None`：无法判定（不是 FLAC、帧结构异常等），调用方应保持文件原样
pub fn tail_len(data: &[u8]) -> Option<usize> {
    let len = data.len();
    let mut pos = audio_offset(data)?;
    let mut header;
    loop {
        header = header_len(data, pos)?;
        // 找下一帧：候选点必须自身帧头合法，且当前帧的 CRC-16 恰好落在候选点前两字节。
        let mut q = pos + header;
        let mut crc = crc16(&data[pos..q - 2]);
        let mut next = None;
        while q + 6 <= len {
            if data[q] == 0xFF
                && header_len(data, q).is_some()
                && crc == u16::from_be_bytes([data[q - 2], data[q - 1]])
            {
                next = Some(q);
                break;
            }
            crc = crc16_update(crc, data[q - 2]);
            q += 1;
        }
        match next {
            Some(q) => pos = q,
            None => break,
        }
    }

    // 只信靠近 EOF 的命中：帧内偶发的 16 位碰巧相等不能当作帧尾。
    let min_end = len.saturating_sub(MAX_TRIM).max(pos + header + 2);
    let mut crc = 0u16;
    let mut end = None;
    for i in pos..len - 1 {
        if i + 2 >= min_end && crc == u16::from_be_bytes([data[i], data[i + 1]]) {
            end = Some(i + 2);
        }
        crc = crc16_update(crc, data[i]);
    }
    let end = end?;

    match len - end {
        0 => Some(0),
        n if n <= MAX_TRIM => Some(n),
        _ => None,
    }
}

/// 跳过元数据块，返回第一个音频帧的偏移
fn audio_offset(data: &[u8]) -> Option<usize> {
    if data.len() < 8 || &data[0..4] != b"fLaC" {
        return None;
    }
    let mut pos = 4usize;
    loop {
        if pos + 4 > data.len() {
            return None;
        }
        let last = data[pos] & 0x80 != 0;
        let len = ((data[pos + 1] as usize) << 16)
            | ((data[pos + 2] as usize) << 8)
            | data[pos + 3] as usize;
        pos = pos.checked_add(4 + len)?;
        if pos > data.len() {
            return None;
        }
        if last {
            return Some(pos);
        }
    }
}

/// 解析帧头并用 CRC-8 校验，返回帧头总长度
fn header_len(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 6 > data.len() {
        return None;
    }
    if data[pos] != 0xFF || (data[pos + 1] & 0xFE) != 0xF8 {
        return None;
    }
    let blocksize_code = data[pos + 2] >> 4;
    let samplerate_code = data[pos + 2] & 0x0F;
    if blocksize_code == 0 || samplerate_code == 15 {
        return None;
    }
    let channel = data[pos + 3] >> 4;
    let sample_size = (data[pos + 3] >> 1) & 0x07;
    if channel > 10 || sample_size == 3 || (data[pos + 3] & 1) != 0 {
        return None;
    }

    // 帧/采样编号：UTF-8 风格变长编码
    let mut i = pos + 4;
    let first = data[i];
    let digits = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else if first & 0xFC == 0xF8 {
        5
    } else if first & 0xFE == 0xFC {
        6
    } else if first == 0xFE {
        7
    } else {
        return None;
    };
    if i + digits > data.len() {
        return None;
    }
    for k in 1..digits {
        if data[i + k] & 0xC0 != 0x80 {
            return None;
        }
    }
    i += digits;

    i += match blocksize_code {
        6 => 1,
        7 => 2,
        _ => 0,
    };
    i += match samplerate_code {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    if i >= data.len() || data[i] != crc8(&data[pos..i]) {
        return None;
    }
    Some(i + 1 - pos)
}

fn crc8(data: &[u8]) -> u8 {
    let mut c: u8 = 0;
    for &b in data {
        c ^= b;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ 0x07
            } else {
                c << 1
            };
        }
    }
    c
}

fn crc16_update(mut c: u16, b: u8) -> u16 {
    c ^= (b as u16) << 8;
    for _ in 0..8 {
        c = if c & 0x8000 != 0 {
            (c << 1) ^ 0x8005
        } else {
            c << 1
        };
    }
    c
}

fn crc16(data: &[u8]) -> u16 {
    let mut c = 0u16;
    for &b in data {
        c = crc16_update(c, b);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(number: u32, payload: &[u8]) -> Vec<u8> {
        // 同步码 + 块大小码 1(192) + 采样率码 1 + 单声道 + 12-bit
        let mut head = vec![0xFF, 0xF8, 0x11, 0x04];
        // 帧号固定用 1 字节编码，只给单测用
        assert!(number < 0x80);
        head.push(number as u8);
        let crc = crc8(&head);
        head.push(crc);
        let mut frame = head;
        frame.extend_from_slice(payload);
        let crc16 = crc16(&frame);
        frame.extend_from_slice(&crc16.to_be_bytes());
        frame
    }

    fn flac(frames: &[Vec<u8>], trailer: &[u8]) -> Vec<u8> {
        let mut data = b"fLaC".to_vec();
        // STREAMINFO 元数据块（34 字节内容）
        let mut info = vec![0x80u8];
        info.extend_from_slice(&34u32.to_be_bytes()[1..]);
        info.extend_from_slice(&[0u8; 34]);
        data.extend_from_slice(&info);
        for f in frames {
            data.extend_from_slice(f);
        }
        data.extend_from_slice(trailer);
        data
    }

    #[test]
    fn clean_file_reports_zero() {
        let data = flac(&[frame(0, &[1, 2, 3, 4]), frame(1, &[5, 6])], &[]);
        assert_eq!(tail_len(&data), Some(0));
    }

    #[test]
    fn trailer_is_detected() {
        let data = flac(
            &[frame(0, &[1, 2, 3, 4])],
            &[0x3c, 0x36, 0x0e, 0x55, 0xff, 0xf0],
        );
        assert_eq!(tail_len(&data), Some(6));
    }

    #[test]
    fn multi_frame_trailer_is_detected() {
        let data = flac(
            &[frame(0, &[1, 2, 3, 4]), frame(1, &[5, 6])],
            &[
                0xf0, 0x00, 0xff, 0x0f, 0x44, 0x44, 0x40, 0x48, 0x46, 0x3c, 0x36, 0x0e, 0x55, 0xff,
                0xf0,
            ],
        );
        assert_eq!(tail_len(&data), Some(15));
    }

    #[test]
    fn fake_header_in_payload_needs_frame_crc() {
        let mut payload = vec![0xFF, 0xF8, 0x11, 0x04, 0x00];
        payload.push(crc8(&payload));
        payload.extend_from_slice(&[9, 8, 7, 6]);
        let data = flac(&[frame(0, &payload)], &[]);
        assert_eq!(tail_len(&data), Some(0));
    }

    #[test]
    fn non_flac_is_unknown() {
        assert_eq!(tail_len(b"OggS-not-a-flac"), None);
    }
}
