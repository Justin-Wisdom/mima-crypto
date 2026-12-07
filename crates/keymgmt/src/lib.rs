//! 密钥全生命周期管理（题目要求②的核心模块）
//!
//! 负责人：B（安全与协议线）
//! 设计要点：
//!   - 分层：设备根密钥 KEK → SM3-KDF 派生会话密钥；
//!   - 存储：私钥/KEK 加密存储，永不明文落盘；
//!   - 使用：密钥仅在受保护内存区使用，用后即时清零（zeroize）；
//!   - 更新：周期性密钥轮换 + 远程吊销重发；
//!   - 异常路径：掉电/重启/崩溃后不留密钥残留。

use zeroize::{Zeroize, ZeroizeOnDrop};

/// 设备根密钥（KEK），自动清零
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RootKey(pub [u8; 32]);

/// 会话密钥（自动清零）
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKey(pub [u8; 16]);

/// 封装存储的附加认证数据，用于**域分隔**：
/// 同一把 KEK 若还在别处调用 SM4-GCM，AAD 不同就无法互相解封。
const SEAL_AAD: &[u8] = b"a1-36/keymgmt/seal/v1";

/// SM4-GCM 的 IV 长度，与 `sm4::Gcm::seal/open` 的 `&[u8; 12]` 一致。
const GCM_IV_LEN: usize = 12;

/// 从 32 字节 KEK 派生 SM4-GCM 用的 16 字节封装密钥。
///
/// 刻意**不**直接截取 KEK 前 16 字节：用 SM3 做一次域分隔派生，
/// 这样同一份根密钥材料在「封装存储」之外还有别的用途时也不会复用密钥。
fn seal_key(kek: &RootKey) -> sm4::Sm4Key {
    let mut buf = Vec::with_capacity(32 + 24);
    buf.extend_from_slice(&kek.0);
    buf.extend_from_slice(b"a1-36/keymgmt/seal-key/v1");
    let digest = sm3::digest(&buf);

    let mut key = [0u8; sm4::KEY_LEN];
    key.copy_from_slice(&digest[..sm4::KEY_LEN]);
    sm4::Sm4Key(key)
}

/// 基于 SM3 的 KDF：`SM3(KEK ‖ context ‖ counter)` 截前 16 字节。
///
/// 计数器用**定长 4 字节大端**编码，这一点很关键：变长计数器会让
/// `(context, counter)` 的拼接产生歧义（`"a"‖0x62000000` 与 `"ab"‖0x00000000`
/// 字节串不同但可能撞上），定长后 `len(context)` 必须相等才可能相等，歧义消失。
pub fn derive_session_key(kek: &RootKey, context: &[u8], counter: u32) -> SessionKey {
    let mut buf = Vec::with_capacity(32 + context.len() + 4);
    buf.extend_from_slice(&kek.0);
    buf.extend_from_slice(context);
    buf.extend_from_slice(&counter.to_be_bytes());
    let digest = sm3::digest(&buf);

    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    SessionKey(key)
}

/// 加密存储：用 KEK 经 SM4-GCM 封装密钥材料。
///
/// 落盘格式：`IV(12) ‖ 密文(与明文等长) ‖ 标签(16)`。
/// 每次调用都取新的随机 IV，因此同样的材料两次封装得到的字节串不同——
/// 这正是"避免 GCM 在固定 IV 下重用"的必要条件。
pub fn seal_to_store(kek: &RootKey, material: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; GCM_IV_LEN];
    getrandom::getrandom(&mut iv).expect("系统随机数源不可用");

    let gcm = sm4::Gcm::new(seal_key(kek));
    let (ciphertext, tag) = gcm.seal(&iv, SEAL_AAD, material);

    let mut out = Vec::with_capacity(GCM_IV_LEN + ciphertext.len() + sm4::GCM_TAG_LEN);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// 从存储解封；长度不足、标签校验失败（被篡改或换错 KEK）一律返回 `None`。
pub fn open_from_store(kek: &RootKey, stored: &[u8]) -> Option<Vec<u8>> {
    const IV_LEN: usize = GCM_IV_LEN;
    const TAG_LEN: usize = sm4::GCM_TAG_LEN;
    if stored.len() < IV_LEN + TAG_LEN {
        return None;
    }
    let iv: [u8; IV_LEN] = stored[..IV_LEN].try_into().ok()?;
    let tag_at = stored.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&stored[tag_at..]);
    let ciphertext = &stored[IV_LEN..tag_at];

    let gcm = sm4::Gcm::new(seal_key(kek));
    gcm.open(&iv, SEAL_AAD, ciphertext, &tag)
}

/// 密钥轮换状态机：记录当前密钥代数、代数内已用消息数、吊销状态。
///
/// 使用方式：每条消息**加密发送前**调用 [`KeyRotation::should_rotate`]，
/// 返回 `true` 表示必须先由 [`derive_session_key`] 取用新代数（`epoch + 1`）的
/// 会话密钥，再发送本条消息——即第 `max_messages` 条消息就已经用新密钥发出。
///
/// 不变量：`used < max_messages` 恒成立（轮换后立即归零）；
/// `revoked == true` 时状态机不再承载任何有效会话，必须重新握手。
pub struct KeyRotation {
    /// 当前密钥代数（每完成一次轮换 +1）
    epoch: u64,
    /// 单个代数内允许承载的最大消息条数（至少为 1）
    max_messages: u64,
    /// 当前代数已承载的消息条数
    used: u64,
    /// 是否已被吊销
    revoked: bool,
}

impl KeyRotation {
    /// `max_messages` 为 0 时按 1 处理，避免"零长度代数"导致每条消息都触发轮换。
    pub fn new(max_messages: u64) -> Self {
        Self {
            epoch: 0,
            max_messages: max_messages.max(1),
            used: 0,
            revoked: false,
        }
    }

    /// 每条消息发送前调用；到达阈值时返回 `true` 表示需触发重新协商。
    ///
    /// 一旦 `revoke()` 过，本函数恒返回 `true`：吊销后不是"换一把密钥"，
    /// 而是整条会话作废，调用方必须检查 [`KeyRotation::is_revoked`] 走重握手流程，
    /// 不要把它当成普通轮换事件循环调用。
    pub fn should_rotate(&mut self) -> bool {
        if self.revoked {
            return true;
        }
        self.used += 1;
        if self.used >= self.max_messages {
            self.used = 0;
            self.epoch += 1;
            true
        } else {
            false
        }
    }

    /// 吊销：立即把状态机标记为失效并清空使用计数。
    ///
    /// 密钥材料本身由持有它的类型负责清零（`RootKey`/`SessionKey` 均派生
    /// `ZeroizeOnDrop`，析构即擦除），本函数只负责状态语义。
    /// 真实系统在此处还应落一条吊销日志（报告素材：吊销时间、代数、原因）。
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.used = 0;
    }

    /// 是否已被吊销。
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// 当前密钥代数。
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// 当前代数内已承载的消息条数。
    pub fn used(&self) -> u64 {
        self.used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_deterministic_and_domain_separated() {
        let kek = RootKey([7u8; 32]);
        let k1 = derive_session_key(&kek, b"link1-telemetry", 0);
        let k2 = derive_session_key(&kek, b"link1-telemetry", 0);
        let k3 = derive_session_key(&kek, b"link2-video", 0);
        assert_eq!(k1.0, k2.0, "同输入必须同输出");
        assert_ne!(k1.0, k3.0, "不同上下文必须输出不同密钥（域分离）");
    }

    #[test]
    fn store_roundtrip_and_tamper() {
        let kek = RootKey([9u8; 32]);
        let stored = seal_to_store(&kek, b"device-private-key-bytes");
        assert_eq!(
            open_from_store(&kek, &stored).unwrap(),
            b"device-private-key-bytes"
        );
        let mut bad = stored.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(
            open_from_store(&kek, &bad).is_none(),
            "落盘数据被篡改必须拒绝"
        );
    }

    #[test]
    fn rotation_triggers() {
        let mut rot = KeyRotation::new(3);
        assert!(!rot.should_rotate());
        assert!(!rot.should_rotate());
        assert!(rot.should_rotate(), "第 3 条消息前应触发轮换");
    }

    #[test]
    fn rotation_advances_epoch_and_resets_counter() {
        let mut rot = KeyRotation::new(2);
        assert_eq!(rot.epoch(), 0);
        assert!(!rot.should_rotate());
        assert!(rot.should_rotate(), "第 2 条消息前应触发轮换");
        assert_eq!(rot.epoch(), 1, "轮换后代数必须 +1");
        assert_eq!(rot.used(), 0, "轮换后计数必须归零");
        assert!(!rot.should_rotate(), "新代数应重新计数");
    }

    #[test]
    fn rotation_zero_threshold_is_treated_as_one() {
        // max_messages = 0 按 1 处理：既不能让代数永不推进，
        // 也不能让 used 溢出或产生除零
        let mut rot = KeyRotation::new(0);
        assert!(rot.should_rotate());
        assert_eq!(rot.epoch(), 1);
        assert!(rot.should_rotate());
        assert_eq!(rot.epoch(), 2);
    }

    #[test]
    fn rotation_revoke_invalidates_session() {
        let mut rot = KeyRotation::new(100);
        assert!(!rot.is_revoked());
        assert!(!rot.should_rotate());
        rot.revoke();
        assert!(rot.is_revoked(), "吊销后必须标记失效");
        assert!(rot.should_rotate(), "吊销后必须强制重新协商");
        assert_eq!(rot.used(), 0, "吊销应清空使用计数");
    }

    // ---------------- KDF ----------------

    #[test]
    fn kdf_separates_key_and_counter() {
        let a = RootKey([1u8; 32]);
        let b = RootKey([2u8; 32]);
        assert_ne!(
            derive_session_key(&a, b"ctx", 0).0,
            derive_session_key(&b, b"ctx", 0).0,
            "不同 KEK 必须导出不同会话密钥"
        );
        assert_ne!(
            derive_session_key(&a, b"ctx", 0).0,
            derive_session_key(&a, b"ctx", 1).0,
            "不同计数器必须导出不同会话密钥"
        );
    }

    // ---------------- 加密存储 ----------------

    #[test]
    fn seal_uses_fresh_iv_every_time() {
        let kek = RootKey([3u8; 32]);
        let first = seal_to_store(&kek, b"device-private-key-bytes");
        let second = seal_to_store(&kek, b"device-private-key-bytes");
        assert_ne!(first, second, "每次封装都必须使用新的随机 IV");
        assert_eq!(
            open_from_store(&kek, &first).unwrap(),
            b"device-private-key-bytes".to_vec()
        );
        assert_eq!(
            open_from_store(&kek, &second).unwrap(),
            b"device-private-key-bytes".to_vec()
        );
    }

    /// 验收标准「密钥材料无明文落盘」的自动化检查：密文中不得出现明文子串。
    #[test]
    fn sealed_blob_contains_no_plaintext() {
        let kek = RootKey([6u8; 32]);
        let material = b"device-private-key-bytes-0123456789";
        let stored = seal_to_store(&kek, material);
        assert!(
            !stored.windows(material.len()).any(|w| w == material),
            "落盘字节中不得出现明文密钥材料"
        );
        assert_eq!(stored.len(), GCM_IV_LEN + material.len() + sm4::GCM_TAG_LEN);
    }

    #[test]
    fn open_rejects_wrong_key_tamper_and_truncation() {
        let kek = RootKey([4u8; 32]);
        let other = RootKey([5u8; 32]);
        let stored = seal_to_store(&kek, b"material");

        assert!(
            open_from_store(&other, &stored).is_none(),
            "换 KEK 必须拒绝"
        );
        assert!(
            open_from_store(&kek, &stored[..10]).is_none(),
            "长度不足必须拒绝"
        );

        // IV 被篡改同样会导致标签校验失败
        let mut bad = stored.clone();
        bad[0] ^= 1;
        assert!(open_from_store(&kek, &bad).is_none(), "篡改 IV 必须拒绝");

        // 密文与标签分别篡改
        let mut bad = stored.clone();
        bad[GCM_IV_LEN] ^= 1;
        assert!(open_from_store(&kek, &bad).is_none(), "篡改密文必须拒绝");

        let mut bad = stored.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_from_store(&kek, &bad).is_none(), "篡改标签必须拒绝");
    }

    /// 域分隔检查：换一个 AAD 就解不开，说明封装确实绑定了用途标签。
    #[test]
    fn seal_is_bound_to_domain_separation_aad() {
        let kek = RootKey([7u8; 32]);
        let stored = seal_to_store(&kek, b"material");

        // 用错误的 AAD 走一遍 GCM open，必须失败
        let iv: [u8; GCM_IV_LEN] = stored[..GCM_IV_LEN].try_into().unwrap();
        let tag_at = stored.len() - sm4::GCM_TAG_LEN;
        let mut tag = [0u8; sm4::GCM_TAG_LEN];
        tag.copy_from_slice(&stored[tag_at..]);
        let gcm = sm4::Gcm::new(seal_key(&kek));
        assert!(
            gcm.open(&iv, b"wrong-aad", &stored[GCM_IV_LEN..tag_at], &tag)
                .is_none(),
            "AAD 不符必须拒绝"
        );
    }
}
