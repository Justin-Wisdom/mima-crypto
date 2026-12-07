//! 安全通信协议层（题目要求②的协议侧：重放/篡改防护）
//!
//! 负责人：B（安全与协议线）
//!
//! 链路① 飞行器 ↔ 地面站：
//!   SM2 双向认证 + SM2 密钥协商 → SM4-GCM 加密报文
//!   抗重放：单调序号 + 滑动窗口 + 时间戳/挑战应答
//!
//! 链路② 飞行器 → 云平台 → 用户（混合加密）：
//!   红线1：不做"飞行器—云平台密钥协商"（云平台必须无法解密）
//!   红线2：不做"飞行器—用户直接密钥协商"（机群规模下用户侧不可行）
//!   做法：SM4 加密数据本体（视频走 OFB），会话密钥用【用户 SM2 公钥】封装上传

use sm2::{PrivateKey, PublicKey, Signature};
use sm4::{Gcm, Ofb, Sm4Key};
use zeroize::Zeroize;

/// 握手随机数长度
const NONCE_LEN: usize = 16;
/// 链路①报文头：序号 8 字节
const LINK1_HEADER_LEN: usize = 8;
/// SM4-GCM 的 IV 长度（与 `sm4::Gcm` 的 `&[u8; 12]` 一致）
const GCM_IV_LEN: usize = 12;
/// SM4-OFB 的 IV 长度（一个分组）
const OFB_IV_LEN: usize = 16;
/// 链路②密文模式标识：GCM 认证加密
const MODE_GCM: u8 = 0x00;
/// 链路②密文模式标识：OFB 流模式（视频等大流量）
const MODE_OFB: u8 = 0x01;

/// 链路①会话状态（握手完成后双方各持一份）
pub struct Link1Session {
    /// SM4-GCM 实例（内含会话密钥，随会话析构自动清零）
    gcm: Gcm,
    /// 下一个待发送序号（单调递增，抗重放的基础）
    send_seq: u64,
    /// 接收侧抗重放滑动窗口
    recv_window: ReplayWindow,
    /// 本端公钥
    our_pk: PublicKey,
    /// 对端公钥
    peer_pk: PublicKey,
    /// 本端握手随机数，需随 [`Link1Session::local_auth`] 一起交给对端
    local_nonce: [u8; NONCE_LEN],
    /// 本端对握手 transcript 的签名
    local_auth: Signature,
}

/// 握手 transcript：双方公钥（**按字节序排列**）+ 本端随机数。
///
/// 排序是必需的：签名方与验证方对「谁在前」必须有一致结论，
/// 否则对端无法重建同一段 transcript 去验签。
fn link1_transcript(a: &PublicKey, b: &PublicKey, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let (first, second) = if a.0 <= b.0 { (a, b) } else { (b, a) };
    let mut t = Vec::with_capacity(65 * 2 + NONCE_LEN);
    t.extend_from_slice(&first.0);
    t.extend_from_slice(&second.0);
    t.extend_from_slice(nonce);
    t
}

impl Link1Session {
    /// 本端握手随机数；需与 [`Link1Session::local_auth`] 一起发给对端完成挑战应答。
    pub fn local_nonce(&self) -> &[u8; NONCE_LEN] {
        &self.local_nonce
    }

    /// 本端对握手 transcript 的签名。
    pub fn local_auth(&self) -> &Signature {
        &self.local_auth
    }

    /// 对端公钥（握手时传入的那把）。
    pub fn peer_public_key(&self) -> &PublicKey {
        &self.peer_pk
    }

    /// 校验对端送来的握手随机数与认证签名（挑战应答的验证侧）。
    pub fn verify_peer_auth(&self, peer_nonce: &[u8; NONCE_LEN], peer_auth: &Signature) -> bool {
        let transcript = link1_transcript(&self.our_pk, &self.peer_pk, peer_nonce);
        sm2::verify(&self.peer_pk, &transcript, peer_auth)
    }

    /// 接收抗重放窗口当前最高序号（诊断用：定位拒收是标签错还是窗口旧）。
    pub fn recv_highest_seq(&self) -> u64 {
        self.recv_window.highest_seq()
    }

    /// 从线上包直接读序号（BE u64，长度不够返回 None；不做任何密码校验）。
    pub fn peek_seq(packet: &[u8]) -> Option<u64> {
        packet
            .get(..LINK1_HEADER_LEN)
            .and_then(|h| h.try_into().ok())
            .map(u64::from_be_bytes)
    }
}

/// 链路①握手（双向认证 + 密钥协商）。
///
/// 输入己方私钥与对端公钥，返回会话状态；对端公钥非法或协商退化时返回 `None`。
///
/// # 设计取舍（重要，写进设计报告）
///
/// 本函数签名不含「对端握手消息」参数，因此采用**静态-静态 SM2 密钥协商**：
/// 把静态密钥同时当作临时密钥使用。这种做法有一个关键性质——
/// `R_self = [d]G = P_self` 本身是公开的，于是**双方都只需「自己的私钥 +
/// 对方的公开公钥」就能算出同一个共享点 U，不需要中转临时公钥**，
/// 单次调用即可完成密钥协商。
///
/// 作为代价，它**不提供前向保密**：私钥一旦泄漏，历史会话密钥即可被重算。
/// 升级为含临时密钥的完整握手需要传输层中转一轮消息，见
/// [`Link1Session::local_nonce`] / [`Link1Session::verify_peer_auth`]：
/// 认证部分（挑战应答）已经做成可双向校验的形式，届时把协商换成
/// `key_exchange(our_static, our_ephemeral, peer_static, peer_ephemeral, ..)`
/// 并补一轮临时公钥交换即可。
///
/// 角色（`Z_A ‖ Z_B` 中谁在前）由**双方公钥的字节序**决定，两侧独立计算
/// 必然得到同一结论，因此不需要协商谁当发起方。
pub fn link1_handshake(
    our_key: &PrivateKey,
    peer_pk: &PublicKey,
    transcript_rng: &mut dyn FnMut(&mut [u8]),
) -> Option<Link1Session> {
    if !sm2::validate_public_key(peer_pk) {
        return None;
    }
    let our_pk = sm2::pubkey_of(our_key);

    // 角色由公钥字典序决定：两侧各自算出的结论一致
    let we_are_initiator = our_pk.0 > peer_pk.0;

    let mut shared = sm2::key_exchange(our_key, our_key, peer_pk, peer_pk, we_are_initiator, 32)?;

    // 会话密钥 = SM3(共享秘密 ‖ 双方公钥 ‖ 域标签)
    // ⚠️ 双方公钥必须按**同一顺序**拼接：若两边各写「自己在前」，
    // 得到的会话密钥不同，且单侧测试全部自洽，只有双向联调才会暴露。
    let (pk_first, pk_second) = if our_pk.0 <= peer_pk.0 {
        (&our_pk, peer_pk)
    } else {
        (peer_pk, &our_pk)
    };
    let mut z = Vec::with_capacity(32 + 65 * 2 + 24);
    z.extend_from_slice(&shared);
    z.extend_from_slice(&pk_first.0);
    z.extend_from_slice(&pk_second.0);
    z.extend_from_slice(b"a1-36/link1/session/v1");
    let digest = sm3::digest(&z);
    let mut key = [0u8; sm4::KEY_LEN];
    key.copy_from_slice(&digest[..sm4::KEY_LEN]);
    shared.zeroize();

    // 挑战应答：生成本端随机数并对 transcript 签名
    let mut local_nonce = [0u8; NONCE_LEN];
    transcript_rng(&mut local_nonce);
    let local_auth =
        sm2::sign_with_pk(our_key, &our_pk, &link1_transcript(&our_pk, peer_pk, &local_nonce));

    Some(Link1Session {
        gcm: Gcm::new(Sm4Key(key)),
        send_seq: 0,
        recv_window: ReplayWindow::new(),
        our_pk,
        peer_pk: peer_pk.clone(),
        local_nonce,
        local_auth,
    })
}

/// 链路①发送：`seq(8) ‖ iv(12) ‖ 密文 ‖ 标签(16)`，序号作 AAD，
/// 每次发送都取新的随机 IV。
pub fn link1_seal(s: &mut Link1Session, payload: &[u8]) -> Vec<u8> {
    let seq = s.send_seq;
    s.send_seq = s.send_seq.wrapping_add(1);

    let mut iv = [0u8; GCM_IV_LEN];
    sm2::fill_random(&mut iv);

    let mut header = [0u8; LINK1_HEADER_LEN];
    header.copy_from_slice(&seq.to_be_bytes());

    // 序号作 AAD：被篡改则标签校验必然失败
    let (ciphertext, tag) = s.gcm.seal(&iv, &header, payload);

    let mut out = Vec::with_capacity(LINK1_HEADER_LEN + GCM_IV_LEN + ciphertext.len() + 16);
    out.extend_from_slice(&header);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// 链路①接收：验标签 → 过序号窗口 → 返回明文。
///
/// 重放（序号重复或过旧）、篡改（序号 / IV / 密文 / 标签任一被改）、
/// 伪造（换密钥）一律返回 `None`。
///
/// 顺序上**先验签再吃序号**：反过来的话，攻击者只要狂发伪造序号就能把
/// 合法报文全部挤出窗口，构成"重放窗口耗尽"型拒绝服务。
pub fn link1_open(s: &mut Link1Session, packet: &[u8]) -> Option<Vec<u8>> {
    const TAG_LEN: usize = sm4::GCM_TAG_LEN;
    if packet.len() < LINK1_HEADER_LEN + GCM_IV_LEN + TAG_LEN {
        return None;
    }
    let seq = u64::from_be_bytes(packet[..LINK1_HEADER_LEN].try_into().ok()?);
    let iv: [u8; GCM_IV_LEN] = packet[LINK1_HEADER_LEN..LINK1_HEADER_LEN + GCM_IV_LEN]
        .try_into()
        .ok()?;
    let tag_at = packet.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&packet[tag_at..]);
    let ciphertext = &packet[LINK1_HEADER_LEN + GCM_IV_LEN..tag_at];

    let plaintext = s
        .gcm
        .open(&iv, &packet[..LINK1_HEADER_LEN], ciphertext, &tag)?;
    if !s.recv_window.check_and_mark(seq) {
        return None;
    }
    Some(plaintext)
}

/// 链路②上行包（飞行器侧生成）
pub struct UplinkPackage {
    /// 用户公钥封装后的会话密钥（SM2 加密，C1C3C2）
    pub wrapped_key: Vec<u8>,
    /// SM4-OFB/GCM 加密的数据本体
    pub ciphertext: Vec<u8>,
    /// 飞行器身份签名（云平台仅可验签，无法解密）
    pub device_sig: [u8; 64],
}

impl UplinkPackage {
    /// 线性格式编码（u32 长度前缀 + 字段字节），供存储与网络传输
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.wrapped_key.len() + self.ciphertext.len() + 64);
        out.extend_from_slice(&(self.wrapped_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.wrapped_key);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.device_sig);
        out
    }

    /// 解码；格式损坏返回 None
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 8 {
            return None;
        }
        let klen = u32::from_le_bytes(buf[0..4].try_into().ok()?) as usize;
        let clen = u32::from_le_bytes(buf[4..8].try_into().ok()?) as usize;
        if buf.len() != 8 + klen + clen + 64 {
            return None;
        }
        let wrapped_key = buf[8..8 + klen].to_vec();
        let ciphertext = buf[8 + klen..8 + klen + clen].to_vec();
        let mut device_sig = [0u8; 64];
        device_sig.copy_from_slice(&buf[8 + klen + clen..]);
        Some(Self {
            wrapped_key,
            ciphertext,
            device_sig,
        })
    }
}

/// 设备签名覆盖的字节串：`wrapped_key ‖ ciphertext`。
///
/// ⚠️ 这里必须把 `wrapped_key` 一起签进去。只签 `ciphertext` 的话，
/// 攻击者可以把包里的 `wrapped_key` 换成"用自己公钥封装的同一会话密钥"，
/// 云平台验签照样通过，而合法用户再也解不开——即所谓的密钥替换攻击。
///
/// 云平台侧验签请调用本函数取负载，不要自己拼，避免两处定义漂移。
pub fn uplink_signed_payload(pkg: &UplinkPackage) -> Vec<u8> {
    let mut signed = Vec::with_capacity(pkg.wrapped_key.len() + pkg.ciphertext.len());
    signed.extend_from_slice(&pkg.wrapped_key);
    signed.extend_from_slice(&pkg.ciphertext);
    signed
}

/// 链路②飞行器侧：生成上行包。
///
/// 流程：随机会话密钥 → SM4 加密数据本体（`video_mode` 走 OFB，否则 GCM）
/// → 用【用户公钥】SM2 封装会话密钥 → 设备私钥签名。
///
/// 密文首字节是模式标识，`link2_unpack` 据此选择解密方式；
/// 这样 [`UplinkPackage`] 的结构与 C 侧已写好的编解码格式都无需改动。
///
/// 云平台全程只见到 `wrapped_key` / `ciphertext` / `device_sig` 三个密文块，
/// 既无法解封会话密钥，也无法解出数据本体。
pub fn link2_pack(
    device_key: &PrivateKey,
    user_pk: &PublicKey,
    data: &[u8],
    video_mode: bool,
) -> UplinkPackage {
    let mut session_key = [0u8; sm4::KEY_LEN];
    sm2::fill_random(&mut session_key);

    let ciphertext = if video_mode {
        // OFB：预生成密钥流、低延迟，适合视频帧
        let mut iv = [0u8; OFB_IV_LEN];
        sm2::fill_random(&mut iv);
        let mut body = data.to_vec();
        Ofb::new(Sm4Key(session_key), iv).apply(&mut body);

        let mut out = Vec::with_capacity(1 + OFB_IV_LEN + body.len());
        out.push(MODE_OFB);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&body);
        out
    } else {
        // GCM：认证加密，遥测/指令用
        let mut iv = [0u8; GCM_IV_LEN];
        sm2::fill_random(&mut iv);
        let (body, tag) = Gcm::new(Sm4Key(session_key)).seal(&iv, b"", data);

        let mut out = Vec::with_capacity(1 + GCM_IV_LEN + body.len() + tag.len());
        out.push(MODE_GCM);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        out
    };

    let wrapped_key = sm2::encrypt(user_pk, &session_key);
    let mut pkg = UplinkPackage {
        wrapped_key,
        ciphertext,
        device_sig: [0u8; 64],
    };
    pkg.device_sig = sm2::sign(device_key, &uplink_signed_payload(&pkg)).0;

    session_key.zeroize();
    pkg
}

/// 链路②用户侧：解开上行包（云平台永远接触不到这一步的明文）。
///
/// 以下任一情况返回 `None`：设备签名不匹配（伪造或 `wrapped_key` 被替换）、
/// 会话密钥解封失败、密文模式未知、GCM 标签/OFB 数据被篡改。
pub fn link2_unpack(
    user_sk: &PrivateKey,
    device_pk: &PublicKey,
    pkg: &UplinkPackage,
) -> Option<Vec<u8>> {
    // 1. 先验设备签名（覆盖 wrapped_key ‖ ciphertext）
    if !sm2::verify(
        device_pk,
        &uplink_signed_payload(pkg),
        &Signature(pkg.device_sig),
    ) {
        return None;
    }

    // 2. 用用户私钥解封会话密钥
    let mut session_key = sm2::decrypt(user_sk, &pkg.wrapped_key)?;
    if session_key.len() != sm4::KEY_LEN {
        session_key.zeroize();
        return None;
    }
    let mut key = [0u8; sm4::KEY_LEN];
    key.copy_from_slice(&session_key);
    session_key.zeroize();

    // 3. 按模式标识解密数据本体
    let body = pkg.ciphertext.as_slice();
    let mode = *body.first()?;
    let plaintext = match mode {
        MODE_GCM => {
            if body.len() < 1 + GCM_IV_LEN + sm4::GCM_TAG_LEN {
                None
            } else {
                let iv: [u8; GCM_IV_LEN] = body[1..1 + GCM_IV_LEN].try_into().ok()?;
                let tag_at = body.len() - sm4::GCM_TAG_LEN;
                let mut tag = [0u8; sm4::GCM_TAG_LEN];
                tag.copy_from_slice(&body[tag_at..]);
                Gcm::new(Sm4Key(key)).open(&iv, b"", &body[1 + GCM_IV_LEN..tag_at], &tag)
            }
        }
        MODE_OFB => {
            if body.len() < 1 + OFB_IV_LEN {
                None
            } else {
                let iv: [u8; OFB_IV_LEN] = body[1..1 + OFB_IV_LEN].try_into().ok()?;
                let mut out = body[1 + OFB_IV_LEN..].to_vec();
                Ofb::new(Sm4Key(key), iv).apply(&mut out);
                Some(out)
            }
        }
        _ => None, // 未知模式，保守拒绝
    };

    // Sm4Key 内部持有拷贝并随析构清零，这里再擦一遍栈上的临时缓冲
    key.zeroize();
    plaintext
}

/// 抗重放滑动窗口（RFC 6479 风格位图窗口）
///
/// 语义约定：
///   - `bitmap` 的第 0 位对应当前最高序号 `highest_seq`，第 `d` 位对应 `highest_seq - d`；
///   - 窗口宽度 64 位；一旦序号滑出窗口，就再也无法与"未来序号"区分，一律拒绝；
///   - 初始 `highest_seq = 0, bitmap = 0`，等价于"尚未收到任何报文"。
///
/// 安全要求：调用方必须**先验签/验 GCM 标签，再调用本函数**。
/// 若先吃序号再验签，攻击者只需伪造序号就能把合法报文挤出窗口，
/// 造成"重放窗口耗尽"型拒绝服务。
pub struct ReplayWindow {
    /// 迄今为止已接受过的最大序号
    highest_seq: u64,
    /// 位图：bit d == 1 表示序号 `highest_seq - d` 已被使用过
    bitmap: u64,
}

impl ReplayWindow {
    /// 窗口宽度（位）。
    pub const WINDOW: u64 = 64;

    pub fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
        }
    }

    /// 当前窗口已接受过的最高序号（用于状态上报与日志）。
    pub fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// 检查并吸收序号；重复或过旧（已滑出窗口）返回 `false`，即判定为重放。
    ///
    /// 只有返回 `true` 的序号才会被写入窗口。
    pub fn check_and_mark(&mut self, seq: u64) -> bool {
        if seq > self.highest_seq {
            // 新序号：整体左移，空出的低位清零，再把新序号本身打点
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= Self::WINDOW {
                // 跳跃超过整个窗口，历史信息全部作废（老序号不再需要区分）
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return true;
        }

        // seq <= highest_seq：落在窗口内还是已经过旧
        let diff = self.highest_seq - seq;
        if diff >= Self::WINDOW {
            return false; // 已滑出窗口，无法判定，保守拒绝
        }
        let mask = 1u64 << diff;
        if self.bitmap & mask != 0 {
            return false; // 该序号已被使用 => 重放
        }
        self.bitmap |= mask;
        true
    }
}

impl Default for ReplayWindow {
    /// 供 clippy::new_without_default 使用，也便于在结构体里 `#[derive(Default)]`。
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_rejects_replay() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_mark(1));
        assert!(w.check_and_mark(2));
        assert!(!w.check_and_mark(2), "重复序号 = 重放，必须拒绝");
        assert!(!w.check_and_mark(1), "回退序号必须拒绝");
        assert!(w.check_and_mark(3));
    }

    #[test]
    fn uplink_package_codec_roundtrip() {
        let pkg = UplinkPackage {
            wrapped_key: b"wrapped-session-key".to_vec(),
            ciphertext: b"encrypted-video-frame".to_vec(),
            device_sig: [0xAB; 64],
        };
        let bytes = pkg.encode();
        let back = UplinkPackage::decode(&bytes).unwrap();
        assert_eq!(back.wrapped_key, pkg.wrapped_key);
        assert_eq!(back.ciphertext, pkg.ciphertext);
        assert_eq!(back.device_sig, pkg.device_sig);
        assert!(
            UplinkPackage::decode(&bytes[..bytes.len() - 1]).is_none(),
            "截断必须解码失败"
        );
    }

    // ---------------- 链路① ----------------

    /// 确定性伪随机源（测试用，避免依赖系统熵）
    fn test_rng(mut seed: u64) -> impl FnMut(&mut [u8]) {
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (seed >> 33) as u8;
            }
        }
    }

    fn keypair(seed: u64) -> (PrivateKey, PublicKey) {
        let mut rng = test_rng(seed);
        sm2::keygen(&mut rng)
    }

    fn session_pair(seed: u64) -> (Link1Session, Link1Session) {
        let (sk_a, pk_a) = keypair(seed);
        let (sk_b, pk_b) = keypair(seed ^ 0x5555);
        let mut rng_a = test_rng(seed ^ 0xAAAA);
        let mut rng_b = test_rng(seed ^ 0xFFFF);
        let sa = link1_handshake(&sk_a, &pk_b, &mut rng_a).expect("A 侧握手失败");
        let sb = link1_handshake(&sk_b, &pk_a, &mut rng_b).expect("B 侧握手失败");
        (sa, sb)
    }

    #[test]
    fn link1_full_handshake_and_channel() {
        let (mut sa, mut sb) = session_pair(0x5EED);

        // 双向通道：A→B、B→A 各自按序号收发
        for i in 0..5u8 {
            let msg = [i; 24];
            let packet = link1_seal(&mut sa, &msg);
            assert_eq!(
                link1_open(&mut sb, &packet).unwrap(),
                msg,
                "第 {i} 条应能解开"
            );
        }
        let reply = link1_seal(&mut sb, b"pong");
        assert_eq!(link1_open(&mut sa, &reply).unwrap(), b"pong");
    }

    #[test]
    fn link1_handshake_matches_and_authenticates() {
        let (sk_a, pk_a) = keypair(0xA1);
        let (sk_b, pk_b) = keypair(0xB2);
        let mut rng_a = test_rng(0x11);
        let mut rng_b = test_rng(0x22);
        let sa = link1_handshake(&sk_a, &pk_b, &mut rng_a).unwrap();
        let sb = link1_handshake(&sk_b, &pk_a, &mut rng_b).unwrap();

        // 两侧独立完成挑战应答互验
        assert!(
            sa.verify_peer_auth(sb.local_nonce(), sb.local_auth()),
            "A 应能验证 B 的握手签名"
        );
        assert!(
            sb.verify_peer_auth(sa.local_nonce(), sa.local_auth()),
            "B 应能验证 A 的握手签名"
        );

        // 换个随机数就验不过
        let mut wrong_nonce = *sb.local_nonce();
        wrong_nonce[0] ^= 1;
        assert!(!sa.verify_peer_auth(&wrong_nonce, sb.local_auth()));

        // 非法对端公钥必须拒绝
        let mut bad_pk = pk_b.clone();
        bad_pk.0[0] = 0x05;
        let mut rng = test_rng(0x33);
        assert!(link1_handshake(&sk_a, &bad_pk, &mut rng).is_none());
    }

    #[test]
    fn link1_rejects_replay_tamper_and_forgery() {
        let (mut sa, mut sb) = session_pair(0x5EED);
        let packet = link1_seal(&mut sa, b"arm/disarm command");

        // 正常收一条
        assert_eq!(link1_open(&mut sb, &packet).unwrap(), b"arm/disarm command");

        // 重放同一条
        assert!(link1_open(&mut sb, &packet).is_none(), "重放必须拒绝");

        // 各类篡改：序号 / IV / 密文 / 标签 / 截断
        for idx in [0usize, 5, 8, 12, 20, 40] {
            let mut bad = packet.clone();
            if idx < bad.len() {
                bad[idx] ^= 1;
                assert!(
                    link1_open(&mut sb, &bad).is_none(),
                    "篡改第 {idx} 字节必须拒绝"
                );
            }
        }
        assert!(link1_open(&mut sb, &packet[..packet.len() - 1]).is_none());
        assert!(link1_open(&mut sb, &packet[..10]).is_none());

        // 伪造：换一对会话密钥发包。先把发送序号推到窗口内的高位，
        // 排除"被序号窗口拒绝"这一干扰因素——拒绝必须来自 GCM 标签不符。
        let (mut sc, _) = session_pair(0xC3);
        for _ in 0..100 {
            let _ = link1_seal(&mut sc, b"noise");
        }
        let forged = link1_seal(&mut sc, b"arm/disarm command");
        assert!(
            link1_open(&mut sb, &forged).is_none(),
            "伪造报文必须拒绝（会话密钥不同，标签必然不符）"
        );
    }

    #[test]
    fn link1_window_survives_out_of_order_within_window() {
        let (mut sa, mut sb) = session_pair(0x5EED);
        let packets: Vec<Vec<u8>> = (0..4).map(|i| link1_seal(&mut sa, &[i])).collect();
        // 乱序但都在窗口内：应全部接受
        assert_eq!(link1_open(&mut sb, &packets[2]).unwrap(), vec![2]);
        assert_eq!(link1_open(&mut sb, &packets[0]).unwrap(), vec![0]);
        assert_eq!(link1_open(&mut sb, &packets[3]).unwrap(), vec![3]);
        assert_eq!(link1_open(&mut sb, &packets[1]).unwrap(), vec![1]);
        // 再来一遍全是重放
        for p in &packets {
            assert!(link1_open(&mut sb, p).is_none());
        }
    }

    // ---------------- 链路② ----------------

    #[test]
    fn link2_hybrid_roundtrip() {
        let (device_sk, device_pk) = keypair(0xD1);
        let (user_sk, user_pk) = keypair(0xE2);

        for (video_mode, data) in [
            (false, b"telemetry frame #1".to_vec()),
            (true, vec![0x5Au8; 4096]), // 视频：大流量走 OFB
        ] {
            let pkg = link2_pack(&device_sk, &user_pk, &data, video_mode);
            assert_eq!(
                link2_unpack(&user_sk, &device_pk, &pkg).unwrap(),
                data,
                "video_mode = {video_mode} 必须能原样恢复"
            );

            // 编码解码后仍然可用（走一遍存储/传输格式）
            let bytes = pkg.encode();
            assert_eq!(
                link2_unpack(
                    &user_sk,
                    &device_pk,
                    &UplinkPackage::decode(&bytes).unwrap()
                )
                .unwrap(),
                data
            );
        }
    }

    /// 云平台视角：包里不该出现任何明文。
    #[test]
    fn link2_ciphertext_hides_plaintext_from_cloud() {
        let (device_sk, _) = keypair(0xD1);
        let (_, user_pk) = keypair(0xE2);
        let data = b"SECRET-TELEMETRY-PAYLOAD-0123456789";
        let pkg = link2_pack(&device_sk, &user_pk, data, false);

        let encoded = pkg.encode();
        assert!(
            !encoded.windows(data.len()).any(|w| w == data),
            "云平台拿到的字节里不得出现明文"
        );
    }

    #[test]
    fn link2_rejects_signature_forgery_and_key_substitution() {
        let (device_sk, device_pk) = keypair(0xD1);
        let (user_sk, user_pk) = keypair(0xE2);
        let (attacker_sk, attacker_pk) = keypair(0xF3);
        let data = b"telemetry frame";
        let pkg = link2_pack(&device_sk, &user_pk, data, false);
        assert!(link2_unpack(&user_sk, &device_pk, &pkg).is_some());

        // 篡改密文本体
        let mut bad = UplinkPackage {
            wrapped_key: pkg.wrapped_key.clone(),
            ciphertext: pkg.ciphertext.clone(),
            device_sig: pkg.device_sig,
        };
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(
            link2_unpack(&user_sk, &device_pk, &bad).is_none(),
            "篡改密文必须拒绝"
        );

        // 密钥替换攻击：把 wrapped_key 换成攻击者公钥封装的版本
        let mut swapped = UplinkPackage {
            wrapped_key: pkg.wrapped_key.clone(),
            ciphertext: pkg.ciphertext.clone(),
            device_sig: pkg.device_sig,
        };
        // 让攻击者另封一把会话密钥，并保留原密文
        swapped.wrapped_key = sm2::encrypt(&attacker_pk, &[0u8; sm4::KEY_LEN]);
        assert!(
            link2_unpack(&user_sk, &device_pk, &swapped).is_none(),
            "wrapped_key 被替换必须拒绝（签名覆盖了它）"
        );

        // 签名本身被篡改
        let mut bad_sig = UplinkPackage {
            wrapped_key: pkg.wrapped_key.clone(),
            ciphertext: pkg.ciphertext.clone(),
            device_sig: pkg.device_sig,
        };
        bad_sig.device_sig[0] ^= 1;
        assert!(link2_unpack(&user_sk, &device_pk, &bad_sig).is_none());

        // 换设备公钥（冒充身份）
        assert!(
            link2_unpack(&user_sk, &attacker_pk, &pkg).is_none(),
            "换设备公钥必须拒绝"
        );

        // 用户私钥不对
        assert!(
            link2_unpack(&attacker_sk, &device_pk, &pkg).is_none(),
            "换用户私钥必须拒绝"
        );
    }

    /// 云平台可以验签（不可否认性），但无法解出明文。
    #[test]
    fn link2_cloud_can_verify_but_not_decrypt() {
        let (device_sk, device_pk) = keypair(0xD1);
        let (_, user_pk) = keypair(0xE2);
        let pkg = link2_pack(&device_sk, &user_pk, b"payload", false);

        assert!(
            sm2::verify(
                &device_pk,
                &uplink_signed_payload(&pkg),
                &Signature(pkg.device_sig)
            ),
            "云平台应能验证设备签名"
        );
        // 云平台没有任何私钥可用，只能拿到密文块
        assert!(!pkg.wrapped_key.is_empty() && !pkg.ciphertext.is_empty());
    }
}
