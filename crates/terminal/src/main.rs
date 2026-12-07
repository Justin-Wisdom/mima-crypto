//! 终端代理（低空飞行器物联终端侧密码层）
//!
//! 负责人：C（系统与演示线）
//!
//! 数据流（双向）：
//!   遥测：SITL/飞控 --(MAVLink 明文)--> [本程序] --(link1 加密)--> 地面站 gcs
//!   命令：地面站 gcs --(link1 加密)--> [本程序 --cmd 端口] --(解密注入)--> SITL/飞控
//!
//! 用法：
//!   terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
//!            [--sitl udpin:0.0.0.0:14550] [--to 127.0.0.1:9600] \
//!            [--auth 127.0.0.1:9601] [--cmd 0.0.0.0:9602] [--count 0]
//!
//! 启动流程：加载设备私钥 → link1 握手（SM2 静态协商）→ TCP 交换
//! 挑战应答签名完成双向认证 → 遥测/命令两路并发桥接。

use mavlink::common::MavMessage;
use mavlink::MavHeader;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::exit;
use std::sync::{Arc, Mutex};

fn opt(args: &[String], name: &str, default: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| default.to_string())
}

/// 密钥文件路径净化：仅取文件名拼到当前工作目录，canonicalize 解析后
/// 校验结果必须仍在工作目录内（starts_with 包含校验），任何越界形态直接拒绝。
fn key_path(path: &str) -> std::path::PathBuf {
    // 基目录也必须 canonicalize：Windows 上 fs::canonicalize 返回 \\?\ 前缀的
    // UNC 路径，若 base 不规范化，starts_with 包含校验会把合法路径误判越界。
    let base_raw = std::env::current_dir().unwrap_or_default();
    let base = std::fs::canonicalize(&base_raw).unwrap_or(base_raw);
    let name = std::path::Path::new(path)
        .file_name()
        .unwrap_or_default();
    let candidate = base.join(name);
    match std::fs::canonicalize(&candidate) {
        Ok(p) if p.starts_with(&base) => {
            let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
            if n.ends_with("_sk.hex") || n.ends_with("_pk.hex") {
                p
            } else {
                eprintln!("[terminal] 密钥文件名不符合白名单（*_sk.hex / *_pk.hex）: {n}");
                exit(2);
            }
        }
        _ => {
            eprintln!("[terminal] 拒绝越界密钥路径: {path}");
            exit(2);
        }
    }
}

fn load_sk(path: &str) -> sm2::PrivateKey {
    let s = fs::read_to_string(key_path(path)).unwrap_or_else(|e| {
        eprintln!("[terminal] 读取私钥失败 {path}: {e}");
        exit(1);
    });
    let raw = hex::decode(s.trim()).unwrap_or_else(|e| {
        eprintln!("[terminal] 私钥 hex 解析失败: {e}");
        exit(1);
    });
    sm2::PrivateKey(raw.try_into().unwrap_or_else(|_| {
        eprintln!("[terminal] 私钥必须 32 字节");
        exit(1);
    }))
}

fn load_pk(path: &str) -> sm2::PublicKey {
    let s = fs::read_to_string(key_path(path)).unwrap_or_else(|e| {
        eprintln!("[terminal] 读取公钥失败 {path}: {e}");
        exit(1);
    });
    let raw = hex::decode(s.trim()).unwrap_or_else(|e| {
        eprintln!("[terminal] 公钥 hex 解析失败: {e}");
        exit(1);
    });
    sm2::PublicKey(raw.try_into().unwrap_or_else(|_| {
        eprintln!("[terminal] 公钥必须 65 字节（04‖X‖Y）");
        exit(1);
    }))
}

/// MAVLink v2 帧序列化为字节（供加密层处理）
fn serialize_frame(header: MavHeader, msg: &MavMessage) -> Vec<u8> {
    let mut raw = mavlink::MAVLinkV2MessageRaw::new();
    raw.serialize_message(header, msg);
    // MAVLink v2 帧长 = 起始符(1) + 头部(9) + 载荷 + CRC(2)
    let len = 1 + 9 + raw.payload_length() as usize + 2;
    raw.raw_bytes()[..len].to_vec()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" || args[1] == "help" {
        eprintln!("用法:");
        eprintln!("  链路①桥接: terminal --sk <私钥hex> --peer-pk <对端公钥hex> [--sitl udpin:0.0.0.0:14550] [--to 127.0.0.1:9600] [--auth 127.0.0.1:9601] [--cmd 0.0.0.0:9602] [--count 0]");
        eprintln!("  链路②上云: terminal uplink --sk <私钥hex> --user-pk <用户公钥hex> --file <视频文件> [--cloud 127.0.0.1:9700]");
        exit(if args.len() >= 2 { 0 } else { 2 });
    }
    if args[1] == "uplink" {
        uplink(&args[2..]);
        return;
    }
    bridge(&args[1..]);
}

/// 链路②：视频文件 → SM4-OFB 加密 → 用户公钥封装会话密钥 → 设备签名 → 上云
fn uplink(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("用法: terminal uplink --sk <私钥hex> --user-pk <用户公钥hex> --file <视频文件> [--cloud 127.0.0.1:9700]");
        exit(0);
    }
    let sk = load_sk(&opt(args, "--sk", "device_sk.hex"));
    let user_pk = load_pk(&opt(args, "--user-pk", "user_pk.hex"));
    let cloud = opt(args, "--cloud", "127.0.0.1:9700");
    let file = opt(args, "--file", "");
    if file.is_empty() {
        eprintln!("uplink 需要 --file <视频文件>");
        exit(2);
    }
    let data = std::fs::read(&file).unwrap_or_else(|e| {
        eprintln!("[terminal] 读取文件失败 {file}: {e}");
        exit(1);
    });
    println!(
        "[terminal] 待上传 {}：{} 字节，SM3 摘要 {}",
        file,
        data.len(),
        hex::encode(sm3::digest(&data))
    );

    let pkg = protocol::link2_pack(&sk, &user_pk, &data, true);
    let bytes = pkg.encode();
    println!(
        "[terminal] 混合加密完成：封装密钥 {}B + 密文 {}B + 签名 64B（明文不出终端）",
        pkg.wrapped_key.len(),
        pkg.ciphertext.len()
    );

    let mut tcp = TcpStream::connect(&cloud).unwrap_or_else(|e| {
        eprintln!("[terminal] 连接云平台失败 {cloud}: {e}");
        exit(1);
    });
    tcp.write_all(b"STORE\n").unwrap();
    tcp.write_all(&(bytes.len() as u64).to_le_bytes()).unwrap();
    tcp.write_all(&bytes).unwrap();
    let mut resp = String::new();
    let mut b = [0u8; 1];
    while tcp.read(&mut b).map(|n| n > 0).unwrap_or(false) {
        if b[0] == b'\n' {
            break;
        }
        resp.push(b[0] as char);
    }
    println!("[terminal] 云平台响应: {resp}");
}

fn bridge(args: &[String]) {
    let sk = load_sk(&opt(args, "--sk", "device_sk.hex"));
    let peer_pk = load_pk(&opt(args, "--peer-pk", "gcs_pk.hex"));
    let sitl = opt(args, "--sitl", "udpin:0.0.0.0:14550");
    let to = opt(args, "--to", "127.0.0.1:9600");
    let auth = opt(args, "--auth", "127.0.0.1:9601");
    let cmd = opt(args, "--cmd", "0.0.0.0:9602");
    let peer_arg = opt(args, "--sitl-peer", "");
    let configured_peer: Option<SocketAddr> = if peer_arg.is_empty() { None } else {
        Some(peer_arg.parse().expect("--sitl-peer must be ip:port"))
    };
    let count: u64 = opt(args, "--count", "0").parse().unwrap_or(0);

    // 1) link1 握手：SM2 静态协商，派生会话密钥
    let mut rng = |buf: &mut [u8]| getrandom::getrandom(buf).expect("OS RNG 不可用");
    let session =
        protocol::link1_handshake(&sk, &peer_pk, &mut rng).expect("link1 握手失败（对端公钥非法）");
    println!("[terminal] link1 密钥协商完成，会话密钥已派生");

    // 2) 双向认证：TCP 交换挑战应答签名
    let mut tcp = TcpStream::connect(&auth).unwrap_or_else(|e| {
        eprintln!("[terminal] 连接地面站认证端口失败 {auth}: {e}");
        exit(1);
    });
    let mut hello = Vec::with_capacity(80);
    hello.extend_from_slice(session.local_nonce());
    hello.extend_from_slice(&session.local_auth().0);
    tcp.write_all(&hello).expect("发送认证消息失败");
    let mut peer_hello = [0u8; 80];
    tcp.read_exact(&mut peer_hello)
        .expect("读取对端认证消息失败");
    let mut peer_nonce = [0u8; 16];
    peer_nonce.copy_from_slice(&peer_hello[..16]);
    let mut peer_sig = [0u8; 64];
    peer_sig.copy_from_slice(&peer_hello[16..]);
    if !session.verify_peer_auth(&peer_nonce, &sm2::Signature(peer_sig)) {
        eprintln!("[terminal] 地面站身份认证失败，终止连接");
        exit(1);
    }
    println!("[terminal] 双向身份认证通过（SM2 挑战应答）");

    // 3) 双向桥接：遥测路 + 命令路，共享同一 link1 会话（双向对称）
    let session = Arc::new(Mutex::new(session));
    let sitl_bind = sitl.strip_prefix("udpin:").unwrap_or(&sitl).to_string();
    let sitl_sock = Arc::new(UdpSocket::bind(&sitl_bind).unwrap_or_else(|e| {
        eprintln!("[terminal] 连接 SITL/飞控失败 {sitl_bind}: {e}");
        exit(1);
    }));
    let to_sock = UdpSocket::bind("0.0.0.0:0").expect("UDP 绑定失败");
    let cmd_sock = UdpSocket::bind(&cmd).unwrap_or_else(|e| {
        eprintln!("[terminal] 命令端口绑定失败 {cmd}: {e}");
        exit(1);
    });
    let sitl_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(configured_peer));
    println!("[terminal] 桥接开始：{sitl} --加密--> {to}；命令通道监听 {cmd}");

    // 遥测路（飞控 → 加密 → gcs）
    {
        let sitl_sock = Arc::clone(&sitl_sock);
        let sitl_peer = Arc::clone(&sitl_peer);
        let session = Arc::clone(&session);
        std::thread::spawn(move || {
            let mut n: u64 = 0;
            let mut buf = [0u8; 2048];
            loop {
                let (len, from) = match sitl_sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[terminal] MAVLink 接收错误: {e}");
                        continue;
                    }
                };
                if configured_peer.is_some_and(|peer| peer != from) {
                    continue;
                }
                // 一个 UDP 数据报可能携带多帧，逐帧解析
                let mut pr = mavlink::peek_reader::PeekReader::new(&buf[..len]);
                loop {
                    match mavlink::read_v2_msg::<MavMessage, _>(&mut pr) {
                        Ok((header, msg)) => {
                            // Learn a return route only after parsing a valid MAVLink frame.
                            *sitl_peer.lock().unwrap() = Some(from);
                            let frame = serialize_frame(header, &msg);
                            let packet = {
                                let mut s = session.lock().unwrap();
                                protocol::link1_seal(&mut s, &frame)
                            };
                            if let Err(e) = to_sock.send_to(&packet, &to) {
                                eprintln!("[terminal] 发送失败: {e}");
                                continue;
                            }
                            n += 1;
                            if n == 1 {
                                println!(
                                    "[terminal] 首条加密遥测已发出（密文 {} 字节，前 32 字节: {}…）",
                                    packet.len(),
                                    hex::encode(&packet[..32.min(packet.len())])
                                );
                            }
                            if n.is_multiple_of(100) {
                                println!("[terminal] 已加密转发 {n} 条 MAVLink 消息");
                            }
                            if count > 0 && n >= count {
                                println!("[terminal] 达到 --count {count}，退出");
                                exit(0);
                            }
                        }
                        Err(_) => break, // 本数据报内已无更多完整帧
                    }
                }
            }
        });
    }

    // 命令路（gcs → 解密 → 注入飞控）
    let mut n: u64 = 0;
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = match cmd_sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[terminal] 命令通道接收错误: {e}");
                continue;
            }
        };
        let frame = {
            let mut s = session.lock().unwrap();
            protocol::link1_open(&mut s, &buf[..len])
        };
        match frame {
            Some(f) => {
                let peer = *sitl_peer.lock().unwrap();
                match peer {
                    Some(p) => {
                        if let Err(e) = sitl_sock.send_to(&f, p) {
                            eprintln!("[terminal] 命令注入失败: {e}");
                            continue;
                        }
                        n += 1;
                        println!("[terminal] 注入命令 {n} 帧 {}B", f.len());
                    }
                    None => {
                        eprintln!("[terminal] 命令已解密但尚无遥测来源（飞控地址未知），丢弃");
                    }
                }
            }
            None => {
                eprintln!("[terminal] ⚠ 非法命令包被拒绝（{len} 字节，来自 {from}）——可能是重放/篡改/伪造");
            }
        }
    }
}
